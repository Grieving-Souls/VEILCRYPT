//! ML-KEM-768 key files. Format (little-endian):
//! magic "CWKL" | version u8 (=1) | kind u8 (0 private, 1 public) | kem_id u8 (=1) | reserved u8 |
//! key_len u16 | key bytes
//! Private keys are 2400 bytes, public keys 1184 bytes (ML-KEM-768 FIPS 203).

use crate::error::{Error, ErrorKind, Result};
use ml_kem::kem::{Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey};
use ml_kem::{Ciphertext, EncodedSizeUser, KemCore, MlKem768, MlKem768Params};
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

pub const KEY_MAGIC: &[u8; 4] = b"CWKL";
pub const KEM_ID_ML_KEM_768: u8 = 1;
pub const PRIVATE_LEN: usize = 2400;
pub const PUBLIC_LEN: usize = 1184;

pub struct KeyPair {
    pub private: Vec<u8>,
    pub public: Vec<u8>,
}

impl Drop for KeyPair {
    fn drop(&mut self) {
        self.private.zeroize();
    }
}

pub fn generate() -> Result<KeyPair> {
    let (dk, ek) = MlKem768::generate(&mut OsRng);
    Ok(KeyPair { private: dk.as_bytes().to_vec(), public: ek.as_bytes().to_vec() })
}

pub fn encapsulate(public: &[u8]) -> Result<(Vec<u8>, [u8; 32])> {
    let pk = decode_public(public)?;
    let (ct, ss) = pk.encapsulate(&mut OsRng).map_err(|_| Error::new(ErrorKind::BadKey, "encapsulation failed"))?;
    Ok((ct.as_slice().to_vec(), ss.as_slice().try_into().unwrap()))
}

pub fn decapsulate(private: &[u8], ct: &[u8]) -> Result<[u8; 32]> {
    let dk = decode_private(private)?;
    if ct.len() != 1088 {
        return Err(Error::new(ErrorKind::BadKey, "kem ciphertext length"));
    }
    let c = <Ciphertext<MlKem768>>::try_from(ct).map_err(|_| Error::new(ErrorKind::BadKey, "kem ciphertext"))?;
    let ss = dk.decapsulate(&c).map_err(|_| Error::new(ErrorKind::BadKey, "decapsulation failed"))?;
    Ok(ss.as_slice().try_into().unwrap())
}

fn decode_public(bytes: &[u8]) -> Result<EncapsulationKey<MlKem768Params>> {
    if bytes.len() != PUBLIC_LEN {
        return Err(Error::new(ErrorKind::BadKey, "public key length"));
    }
    Ok(EncapsulationKey::<MlKem768Params>::from_bytes(bytes.try_into().unwrap()))
}

fn decode_private(bytes: &[u8]) -> Result<DecapsulationKey<MlKem768Params>> {
    if bytes.len() != PRIVATE_LEN {
        return Err(Error::new(ErrorKind::BadKey, "private key length"));
    }
    Ok(DecapsulationKey::<MlKem768Params>::from_bytes(bytes.try_into().unwrap()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    Private,
    Public,
}

impl KeyKind {
    fn id(self) -> u8 {
        match self {
            KeyKind::Private => 0,
            KeyKind::Public => 1,
        }
    }
}

pub fn serialize(kind: KeyKind, key: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(10 + key.len());
    out.extend_from_slice(KEY_MAGIC);
    out.push(1);
    out.push(kind.id());
    out.push(KEM_ID_ML_KEM_768);
    out.push(0);
    out.extend_from_slice(&(key.len() as u16).to_le_bytes());
    out.extend_from_slice(key);
    out
}

pub fn parse(data: &[u8]) -> Result<(KeyKind, Vec<u8>)> {
    let bad = || Error::new(ErrorKind::BadKey, "not a Cryptwell key file");
    if data.len() < 10 || &data[..4] != KEY_MAGIC || data[4] != 1 || data[7] != 0 || data[6] != KEM_ID_ML_KEM_768 {
        return Err(bad());
    }
    let kind = match data[5] {
        0 => KeyKind::Private,
        1 => KeyKind::Public,
        _ => return Err(bad()),
    };
    let len = u16::from_le_bytes([data[8], data[9]]) as usize;
    if data.len() != 10 + len {
        return Err(bad());
    }
    let expected = match kind {
        KeyKind::Private => PRIVATE_LEN,
        KeyKind::Public => PUBLIC_LEN,
    };
    if len != expected {
        return Err(bad());
    }
    Ok((kind, data[10..].to_vec()))
}

/// Public fingerprint: SHA-256 over kind byte || public key, first 16 bytes hex.
pub fn fingerprint(public: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update([1u8]);
    h.update(public);
    let d = h.finalize();
    d[..16].iter().map(|b| format!("{b:02x}")).collect()
}
