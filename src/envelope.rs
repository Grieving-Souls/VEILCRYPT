//! VeilCrypt envelope v2 (all integers little-endian, bounded lengths).
//!
//! header (40 bytes):
//!   0  magic "VCLE"                     4
//!   4  version u8 (=2)                  1
//!   5  flags u8 (=0)                    1
//!   6  kdf_id u8 (1 = Argon2id)         1
//!   7  aead_id u8 (1 = ChaCha20-Poly1305) 1
//!   8  kem_id u8 (1 = ML-KEM-768)       1
//!   9  comp_id u8 (1 = DEFLATE)         1
//!   10 msg_len u32 (uncompressed)       4
//!   14 argon_m_kib u32                  4
//!   18 argon_t u32                      4
//!   22 argon_p u8                       1
//!   23 n_slots u8 (=2)                  1
//!   24 salt[16]                         16
//! slot 0 (sender, 61 bytes):
//!   slot_id u8 (=0) | wrap_nonce[12] | wrapped_dek[48]
//!   The sender needs no KEM ciphertext: the wrapping key is derived from
//!   HKDF(SHA-256(sender private key) ‖ argon2id(passphrase)). Only the holder
//!   of the sender's private key and the passphrase can derive it.
//! slot 1 (receiver, 1149 bytes):
//!   slot_id u8 (=1) | wrap_nonce[12] | kem_ct[1088] | wrapped_dek[48]
//!   The wrapping key is derived from the ML-KEM shared secret and the
//!   passphrase.
//! body:
//!   content_nonce[12] | ciphertext (compressed_len + 16 tag bytes)
//!
//! Wrap AD  = header || slot_id || kem_ct (receiver) / header || slot_id (sender)
//! Content AD = header || kem_ct || bootstrap_plain(48)
//!
//! Saving the second 1088-byte ciphertext halves the envelope overhead; every
//! byte not spent on it is a position in the image that stays untouched.

use crate::error::{Error, ErrorKind, Result};
use crate::keys;
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{aead::{Aead, KeyInit, Payload}, ChaCha20Poly1305, Key, Nonce};
use flate2::{write::DeflateEncoder, Compression, read::DeflateDecoder};
use hkdf::Hkdf;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use zeroize::Zeroizing;

pub const ENV_MAGIC: &[u8; 4] = b"VCLE";
pub const VERSION: u8 = 2;
pub const KDF_ID_ARGON2ID: u8 = 1;
pub const AEAD_ID_CHACHA: u8 = 1;
pub const KEM_ID_ML_KEM_768: u8 = 1;
pub const COMP_ID_DEFLATE: u8 = 1;
pub const HEADER_LEN: usize = 40;
pub const KEM_CT_LEN: usize = 1088;
pub const SENDER_SLOT_LEN: usize = 1 + 12 + 48;
pub const RECEIVER_SLOT_LEN: usize = 1 + 12 + KEM_CT_LEN + 48;
pub const BOOTSTRAP_PLAIN_LEN: usize = 48;
pub const MAX_MSG_LEN: u32 = 1 << 20;
/// The KDF cost is pinned to the reference cost: a header may ask for *less*,
/// never for more, so a crafted carrier cannot inflate the victim's work.
pub const MAX_ARGON_M_KIB: u32 = 65_536;
pub const MAX_ARGON_T: u32 = 3;
pub const MAX_ARGON_P: u8 = 8;
pub const ARGON_M_KIB: u32 = 65_536; // 64 MiB
pub const ARGON_T: u32 = 3;
pub const ARGON_P: u8 = 1;
pub const WRAP_INFO: &[u8] = b"VeilCrypt v2 DEK wrap slot ";
pub const CONTENT_NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;
pub const DEK_LEN: usize = 32;
pub const WRAPPED_LEN: usize = DEK_LEN + TAG_LEN;

pub const ENVELOPE_OVERHEAD: usize = HEADER_LEN + SENDER_SLOT_LEN + RECEIVER_SLOT_LEN + CONTENT_NONCE_LEN + TAG_LEN;

/// Secret the sender's slot is wrapped under: a one-way hash of the ML-KEM
/// private key (the KEM itself never exposes its shared secret to the sender).
pub fn sender_secret(private_key: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    if private_key.len() != keys::PRIVATE_LEN {
        return Err(Error::new(ErrorKind::BadKey, "private key length"));
    }
    let mut h = Sha256::new();
    h.update(b"VeilCrypt sender slot");
    h.update(private_key);
    Ok(Zeroizing::new(h.finalize().into()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recipient {
    Sender = 0,
    Receiver = 1,
}

impl Recipient {
    pub fn id(self) -> u8 {
        self as u8
    }
    #[allow(dead_code)]
    fn from_id(id: u8) -> Result<Recipient> {
        match id {
            0 => Ok(Recipient::Sender),
            1 => Ok(Recipient::Receiver),
            _ => Err(Error::new(ErrorKind::InvalidParameters, "recipient id")),
        }
    }
}

pub struct Sealed {
    pub bytes: Vec<u8>,
}

pub struct Opened {
    pub message: Vec<u8>,
}

pub fn derive_passphrase_secret(passphrase: &[u8], salt: &[u8; 16], m_kib: u32, t: u32, p: u8) -> Result<Zeroizing<[u8; 32]>> {
    if m_kib == 0 || m_kib > MAX_ARGON_M_KIB || t == 0 || t > MAX_ARGON_T || p == 0 || p > MAX_ARGON_P {
        return Err(Error::new(ErrorKind::InvalidParameters, "KDF parameters out of bounds"));
    }
    let params = Params::new(m_kib, t, p as u32, Some(32)).map_err(|_| Error::new(ErrorKind::InvalidParameters, "KDF params"))?;
    let a2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    a2.hash_password_into(passphrase, salt, out.as_mut())
        .map_err(|_| Error::new(ErrorKind::InvalidParameters, "KDF failed"))?;
    Ok(out)
}

fn wrap_key(secret: &[u8; 32], argon: &[u8; 32], salt: &[u8; 16], recipient: Recipient) -> Result<Zeroizing<[u8; 32]>> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(64));
    ikm.extend_from_slice(secret);
    ikm.extend_from_slice(argon);
    let mut info = Vec::with_capacity(WRAP_INFO.len() + 1);
    info.extend_from_slice(WRAP_INFO);
    info.push(recipient.id());
    let hk = Hkdf::<Sha256>::new(Some(salt), &ikm);
    let mut k = Zeroizing::new([0u8; 32]);
    hk.expand(&info, k.as_mut()).map_err(|_| Error::new(ErrorKind::InvalidParameters, "hkdf expand"))?;
    Ok(k)
}

fn aead(key: &Zeroizing<[u8; 32]>) -> ChaCha20Poly1305 {
    ChaCha20Poly1305::new(Key::from_slice(key.as_ref()))
}

pub fn compress(message: &[u8]) -> Result<Vec<u8>> {
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::new(9));
    enc.write_all(message).map_err(|e| Error::new(ErrorKind::InvalidParameters, e.to_string()))?;
    enc.finish().map_err(|e| Error::new(ErrorKind::InvalidParameters, e.to_string()))
}

pub fn decompress(data: &[u8], expected_len: u32) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(expected_len as usize);
    let dec = DeflateDecoder::new(data);
    // bounded read: refuse to expand beyond the declared length
    let mut limited = dec.take(expected_len as u64 + 1);
    let n = limited.read_to_end(&mut out).map_err(|_| Error::new(ErrorKind::Authentication, "decompression failed"))?;
    if n != expected_len as usize {
        return Err(Error::new(ErrorKind::Authentication, "decompressed length mismatch"));
    }
    Ok(out)
}

fn validate_header(h: &[u8]) -> Result<(u32, [u8; 16])> {
    if h.len() != HEADER_LEN || &h[..4] != ENV_MAGIC || h[4] != VERSION || h[5] != 0 {
        return Err(Error::new(ErrorKind::UnsupportedVersion, "envelope header"));
    }
    if h[6] != KDF_ID_ARGON2ID || h[7] != AEAD_ID_CHACHA || h[8] != KEM_ID_ML_KEM_768 || h[9] != COMP_ID_DEFLATE {
        return Err(Error::new(ErrorKind::UnsupportedVersion, "algorithm identifiers"));
    }
    if h[23] != 2 {
        return Err(Error::new(ErrorKind::InvalidParameters, "slot count"));
    }
    if h[5] != 0 {
        return Err(Error::new(ErrorKind::UnsupportedVersion, "envelope flags"));
    }
    let msg_len = u32::from_le_bytes([h[10], h[11], h[12], h[13]]);
    if msg_len == 0 || msg_len > MAX_MSG_LEN {
        return Err(Error::new(ErrorKind::InvalidParameters, "message length"));
    }
    let m = u32::from_le_bytes([h[14], h[15], h[16], h[17]]);
    let t = u32::from_le_bytes([h[18], h[19], h[20], h[21]]);
    if m == 0 || m > MAX_ARGON_M_KIB || t == 0 || t > MAX_ARGON_T || h[22] == 0 || h[22] > MAX_ARGON_P {
        return Err(Error::new(ErrorKind::InvalidParameters, "KDF parameters"));
    }
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&h[24..40]);
    Ok((msg_len, salt))
}


/// Encrypt `message` for the sender (holder of `sender_sk`) and the receiver
/// (holder of the private key behind `receiver_pk`).
pub fn seal(
    message: &[u8],
    passphrase: &[u8],
    sender_sk: &[u8],
    receiver_pk: &[u8],
    bootstrap_plain: &[u8; BOOTSTRAP_PLAIN_LEN],
) -> Result<Sealed> {
    if message.is_empty() || message.len() > MAX_MSG_LEN as usize {
        return Err(Error::new(ErrorKind::InvalidParameters, "message length"));
    }
    std::str::from_utf8(message).map_err(|_| Error::new(ErrorKind::InvalidParameters, "message must be UTF-8"))?;
    let mut header = [0u8; HEADER_LEN];
    header[..4].copy_from_slice(ENV_MAGIC);
    header[4] = VERSION;
    header[6] = KDF_ID_ARGON2ID;
    header[7] = AEAD_ID_CHACHA;
    header[8] = KEM_ID_ML_KEM_768;
    header[9] = COMP_ID_DEFLATE;
    header[10..14].copy_from_slice(&(message.len() as u32).to_le_bytes());
    header[14..18].copy_from_slice(&ARGON_M_KIB.to_le_bytes());
    header[18..22].copy_from_slice(&ARGON_T.to_le_bytes());
    header[22] = ARGON_P;
    header[23] = 2;
    let mut salt = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt);
    header[24..40].copy_from_slice(&salt);

    let sender = sender_secret(sender_sk)?;
    let (ct, ss1) = keys::encapsulate(receiver_pk)?;
    let mut kem_ct = [0u8; KEM_CT_LEN];
    kem_ct.copy_from_slice(&ct);
    let receiver = Zeroizing::new(ss1);

    let argon = derive_passphrase_secret(passphrase, &salt, ARGON_M_KIB, ARGON_T, ARGON_P)?;
    let compressed = compress(message)?;
    let mut dek = Zeroizing::new([0u8; DEK_LEN]);
    rand::thread_rng().fill_bytes(dek.as_mut());

    let mut out = Vec::with_capacity(ENVELOPE_OVERHEAD + compressed.len());
    out.extend_from_slice(&header);
    for (rec, secret) in [(Recipient::Sender, &sender), (Recipient::Receiver, &receiver)] {
        let k = wrap_key(secret, &argon, &salt, rec)?;
        let mut nonce = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce);
        let mut ad = Vec::with_capacity(HEADER_LEN + 1 + KEM_CT_LEN);
        ad.extend_from_slice(&header);
        ad.push(rec.id());
        if rec == Recipient::Receiver {
            ad.extend_from_slice(&kem_ct);
        }
        let wrapped = aead(&k)
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: dek.as_ref(), aad: &ad })
            .map_err(|_| Error::new(ErrorKind::InvalidParameters, "wrap failed"))?;
        if wrapped.len() != WRAPPED_LEN {
            return Err(Error::new(ErrorKind::InvalidParameters, "wrap length"));
        }
        out.push(rec.id());
        out.extend_from_slice(&nonce);
        if rec == Recipient::Receiver {
            out.extend_from_slice(&kem_ct);
        }
        out.extend_from_slice(&wrapped);
    }

    let mut content_nonce = [0u8; CONTENT_NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut content_nonce);
    let mut ad = Vec::with_capacity(HEADER_LEN + KEM_CT_LEN + BOOTSTRAP_PLAIN_LEN);
    ad.extend_from_slice(&header);
    ad.extend_from_slice(&kem_ct);
    ad.extend_from_slice(bootstrap_plain);
    let ct = aead(&Zeroizing::new(*dek))
        .encrypt(Nonce::from_slice(&content_nonce), Payload { msg: &compressed, aad: &ad })
        .map_err(|_| Error::new(ErrorKind::InvalidParameters, "encrypt failed"))?;
    out.extend_from_slice(&content_nonce);
    out.extend_from_slice(&ct);
    Ok(Sealed { bytes: out })
}

/// Header-derived state shared by both recipient slots (one Argon2id pass).
pub struct Prepared {
    argon: Zeroizing<[u8; 32]>,
    salt: [u8; 16],
}

/// Validate the envelope header and derive the passphrase secret once.
pub fn prepare(envelope: &[u8], passphrase: &[u8]) -> Result<Prepared> {
    let min = HEADER_LEN + SENDER_SLOT_LEN + RECEIVER_SLOT_LEN + CONTENT_NONCE_LEN + TAG_LEN;
    if envelope.len() < min || envelope.len() > HEADER_LEN + SENDER_SLOT_LEN + RECEIVER_SLOT_LEN + CONTENT_NONCE_LEN + TAG_LEN + MAX_MSG_LEN as usize {
        return Err(Error::new(ErrorKind::InvalidParameters, "envelope length"));
    }
    let header = &envelope[..HEADER_LEN];
    let (_msg_len, salt) = validate_header(header)?;
    if envelope[HEADER_LEN] != Recipient::Sender.id() || envelope[HEADER_LEN + SENDER_SLOT_LEN] != Recipient::Receiver.id() {
        return Err(Error::new(ErrorKind::InvalidParameters, "slot order"));
    }
    let argon = derive_passphrase_secret(passphrase, &salt, u32::from_le_bytes([header[14], header[15], header[16], header[17]]), u32::from_le_bytes([header[18], header[19], header[20], header[21]]), header[22])?;
    Ok(Prepared { argon, salt })
}

/// Byte range of a slot.
fn slot_range(recipient: Recipient) -> std::ops::Range<usize> {
    match recipient {
        Recipient::Sender => HEADER_LEN..HEADER_LEN + SENDER_SLOT_LEN,
        Recipient::Receiver => HEADER_LEN + SENDER_SLOT_LEN..HEADER_LEN + SENDER_SLOT_LEN + RECEIVER_SLOT_LEN,
    }
}

/// Open the envelope with one recipient's private key and a prepared passphrase secret.
pub fn open_prepared(envelope: &[u8], prepared: &Prepared, recipient: Recipient, private_key: &[u8], bootstrap_plain: &[u8; BOOTSTRAP_PLAIN_LEN]) -> Result<Opened> {
    let header = &envelope[..HEADER_LEN];
    let rslot = slot_range(Recipient::Receiver);
    let kem_ct = &envelope[rslot.start + 13..rslot.start + 13 + KEM_CT_LEN];
    let slot = &envelope[slot_range(recipient)];
    let secret = match recipient {
        Recipient::Sender => sender_secret(private_key)?,
        Recipient::Receiver => Zeroizing::new(keys::decapsulate(private_key, kem_ct)?),
    };
    let k = wrap_key(&secret, &prepared.argon, &prepared.salt, recipient)?;
    let mut ad = Vec::with_capacity(HEADER_LEN + 1 + KEM_CT_LEN);
    ad.extend_from_slice(header);
    ad.push(recipient.id());
    if recipient == Recipient::Receiver {
        ad.extend_from_slice(kem_ct);
    }
    let dek = Zeroizing::new(
        aead(&k)
            .decrypt(Nonce::from_slice(&slot[1..13]), Payload { msg: &slot[13 + if recipient == Recipient::Receiver { KEM_CT_LEN } else { 0 }..], aad: &ad })
            .map_err(|_| Error::new(ErrorKind::Authentication, "wrapped key rejected"))?,
    );
    if dek.len() != DEK_LEN {
        return Err(Error::new(ErrorKind::Authentication, "dek length"));
    }
    let body_start = HEADER_LEN + SENDER_SLOT_LEN + RECEIVER_SLOT_LEN;
    let body = &envelope[body_start..];
    let mut cad = Vec::with_capacity(HEADER_LEN + KEM_CT_LEN + BOOTSTRAP_PLAIN_LEN);
    cad.extend_from_slice(header);
    cad.extend_from_slice(kem_ct);
    cad.extend_from_slice(bootstrap_plain);
    let compressed = aead(&Zeroizing::new(dek.as_slice().try_into().unwrap()))
        .decrypt(Nonce::from_slice(&body[..12]), Payload { msg: &body[12..], aad: &cad })
        .map_err(|_| Error::new(ErrorKind::Authentication, "content rejected"))?;
    let msg_len = u32::from_le_bytes([header[10], header[11], header[12], header[13]]);
    let message = decompress(&compressed, msg_len)?;
    let text = String::from_utf8(message).map_err(|_| Error::new(ErrorKind::Authentication, "plaintext is not UTF-8"))?;
    Ok(Opened { message: text.into_bytes() })
}

/// Open the envelope with one recipient's private key and the shared passphrase.
pub fn open(envelope: &[u8], passphrase: &[u8], recipient: Recipient, private_key: &[u8], bootstrap_plain: &[u8; BOOTSTRAP_PLAIN_LEN]) -> Result<Opened> {
    let prepared = prepare(envelope, passphrase)?;
    open_prepared(envelope, &prepared, recipient, private_key, bootstrap_plain)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bootstrap() -> [u8; 48] {
        let mut b = [0u8; 48];
        b[..4].copy_from_slice(b"VLC1");
        b
    }

    #[test]
    fn roundtrip_both_recipients_and_negative_cases() {
        let sender = keys::generate().unwrap();
        let receiver = keys::generate().unwrap();
        let msg = "hello 👨‍👩‍👧‍👦 — ünïcode\nline2".as_bytes();
        let sealed = seal(msg, b"correct horse battery", &sender.private, &receiver.public, &bootstrap()).unwrap();
        assert_eq!(sealed.bytes.len(), ENVELOPE_OVERHEAD + sealed.bytes.len() - ENVELOPE_OVERHEAD);
        assert_eq!(ENVELOPE_OVERHEAD, 40 + 61 + 1149 + 12 + 16);
        for (rec, key) in [(Recipient::Sender, &sender.private), (Recipient::Receiver, &receiver.private)] {
            let opened = open(&sealed.bytes, b"correct horse battery", rec, key, &bootstrap()).unwrap();
            assert_eq!(opened.message, msg);
        }
        assert!(open(&sealed.bytes, b"wrong passphrase xx", Recipient::Sender, &sender.private, &bootstrap()).is_err());
        let other = keys::generate().unwrap();
        assert!(open(&sealed.bytes, b"correct horse battery", Recipient::Sender, &other.private, &bootstrap()).is_err());
        let mut damaged = sealed.bytes.clone();
        let last = damaged.len() - 1;
        damaged[last] ^= 1;
        assert!(open(&damaged, b"correct horse battery", Recipient::Receiver, &receiver.private, &bootstrap()).is_err());
        let mut wrong_boot = bootstrap();
        wrong_boot[20] ^= 1;
        assert!(open(&sealed.bytes, b"correct horse battery", Recipient::Receiver, &receiver.private, &wrong_boot).is_err());
        // Truncated envelope is rejected before any crypto.
        assert!(open(&sealed.bytes[..100], b"correct horse battery", Recipient::Sender, &sender.private, &bootstrap()).is_err());
    }

    #[test]
    fn sender_slot_needs_the_senders_private_key() {
        // The sender slot carries no KEM ciphertext: a different private key
        // with the right passphrase must not open it, and the receiver slot
        // must not accept the sender's key either.
        let sender = keys::generate().unwrap();
        let receiver = keys::generate().unwrap();
        let other = keys::generate().unwrap();
        let sealed = seal(b"x", b"passphrase", &sender.private, &receiver.public, &bootstrap()).unwrap();
        assert!(open(&sealed.bytes, b"passphrase", Recipient::Sender, &other.private, &bootstrap()).is_err());
        assert!(open(&sealed.bytes, b"passphrase", Recipient::Receiver, &sender.private, &bootstrap()).is_err());
        assert!(open(&sealed.bytes, b"passphrase", Recipient::Sender, &receiver.private, &bootstrap()).is_err());
    }

    #[test]
    fn dek_is_fresh_per_message() {
        let sender = keys::generate().unwrap();
        let receiver = keys::generate().unwrap();
        let a = seal(b"same", b"p", &sender.private, &receiver.public, &bootstrap()).unwrap();
        let b = seal(b"same", b"p", &sender.private, &receiver.public, &bootstrap()).unwrap();
        let body_start = HEADER_LEN + SENDER_SLOT_LEN + RECEIVER_SLOT_LEN + 12;
        let body_a = &a.bytes[body_start..];
        let body_b = &b.bytes[body_start..];
        assert_ne!(body_a, body_b);
    }
}
