//! Cryptwell library: embed/extract/inspect built from the envelope, framing, and
//! JPEG signal layers. The CLI is a thin wrapper over this module.

pub mod envelope;
pub mod error;
pub mod frame;
pub mod jpeg_signal;
pub mod keys;
pub mod prng;
pub mod rs;
pub mod util;

use crate::error::{Error, ErrorKind, Result};
use crate::frame::{encode_bootstrap, Bootstrap, Profile, SoftChip, FRAME_HEADER_LEN, RS_N};
use crate::jpeg_signal::{dithers_for, make_seed, Carrier, BOOTSTRAP_CHIPS, MIN_DIM};
use envelope::Recipient;
use zeroize::Zeroizing;

/// Chips below this normalized confidence are handed to the RS decoder as erasures.
pub const ERASURE_THRESHOLD: f32 = 0.4;
pub const MIN_PASSPHRASE_LEN: usize = 8;
pub const MAX_PASSPHRASE_LEN: usize = 1024;

#[derive(Debug, Clone)]
pub struct InspectReport {
    pub width: u32,
    pub height: u32,
    pub blocks: usize,
    pub payload_chips: usize,
    /// Maximum compressed-message bytes per profile.
    pub capacity_balanced: usize,
    pub capacity_robust: usize,
    pub bootstrap: Option<Bootstrap>,
}

fn capacity_bytes(car: &Carrier, profile: Profile) -> usize {
    let chips = car.total_positions().saturating_sub(BOOTSTRAP_CHIPS);
    profile.frame_capacity_bytes(chips).saturating_sub(FRAME_HEADER_LEN + envelope::ENVELOPE_OVERHEAD)
}

pub fn inspect(jpeg: &[u8]) -> Result<InspectReport> {
    let car = jpeg_signal::decode_image(jpeg)?;
    let bootstrap = if car.luma.w >= MIN_DIM as usize && car.luma.h >= MIN_DIM as usize {
        read_bootstrap(&car).ok().map(|(b, _)| b)
    } else {
        None
    };
    Ok(InspectReport {
        width: car.luma.w as u32,
        height: car.luma.h as u32,
        blocks: car.luma.bw * car.luma.bh,
        payload_chips: car.total_positions().saturating_sub(BOOTSTRAP_CHIPS),
        capacity_balanced: capacity_bytes(&car, Profile::BALANCED),
        capacity_robust: capacity_bytes(&car, Profile::ROBUST),
        bootstrap,
    })
}

pub fn check_dimensions(car: &Carrier) -> Result<()> {
    if car.luma.w < MIN_DIM as usize || car.luma.h < MIN_DIM as usize || car.total_positions() <= BOOTSTRAP_CHIPS {
        return Err(Error::new(ErrorKind::Capacity, format!("image must be at least {MIN_DIM}x{MIN_DIM} pixels")));
    }
    Ok(())
}

fn read_bootstrap(car: &Carrier) -> Result<(Bootstrap, Vec<SoftChip>)> {
    let positions = car.bootstrap_positions();
    // Probe the profile by reading with each delta: the bootstrap dither depends on delta.
    for profile in [Profile::BALANCED, Profile::ROBUST] {
        let dithers = dithers_for(positions.len(), profile.delta, None);
        let chips = car.read_chips(&positions, &dithers, profile.delta);
        if let Ok(bs) = frame::decode_bootstrap(&chips) {
            if bs.profile == profile.id {
                return Ok((bs, Vec::new()));
            }
        }
    }
    Err(Error::new(ErrorKind::BootstrapMissing, "no Cryptwell bootstrap in image"))
}

/// Embed `message` into `source_jpeg` and return the new JPEG bytes.
pub fn embed(source_jpeg: &[u8], message: &[u8], passphrase: &[u8], sender_pk: &[u8], receiver_pk: &[u8], profile: Profile) -> Result<Vec<u8>> {
    if passphrase.len() < MIN_PASSPHRASE_LEN || passphrase.len() > MAX_PASSPHRASE_LEN {
        return Err(Error::new(ErrorKind::InvalidParameters, format!("passphrase must be {MIN_PASSPHRASE_LEN}-{MAX_PASSPHRASE_LEN} bytes")));
    }
    let mut car = jpeg_signal::decode_image(source_jpeg)?;
    check_dimensions(&car)?;
    // Capacity check before any expensive KDF/KEM work or output writing.
    let compressed = envelope::compress(message)?;
    let frame_len = FRAME_HEADER_LEN + envelope::ENVELOPE_OVERHEAD + compressed.len();
    let needed = profile.payload_chips_for(frame_len);
    let available = car.total_positions() - BOOTSTRAP_CHIPS;
    if needed > available {
        return Err(Error::new(
            ErrorKind::Capacity,
            format!(
                "frame is {frame_len} bytes but this image carries at most {} frame bytes at profile {} ({} compressed message bytes); reduce the message or use a larger image",
                profile.frame_capacity_bytes(available),
                profile.name,
                profile.frame_capacity_bytes(available).saturating_sub(FRAME_HEADER_LEN + envelope::ENVELOPE_OVERHEAD)
            ),
        ));
    }
    let seed = make_seed();
    let bootstrap = Bootstrap { version: 1, profile: profile.id, frame_len: frame_len as u32, seed };
    let plain = bootstrap.plain();
    let sealed = envelope::seal(message, passphrase, sender_pk, receiver_pk, &plain)?;

    let mut frame = Vec::with_capacity(frame_len);
    frame.extend_from_slice(&(frame_len as u32).to_le_bytes());
    frame.extend_from_slice(&sealed.bytes);
    let crc = frame::crc32(&sealed.bytes);
    frame.extend_from_slice(&crc.to_le_bytes());
    debug_assert_eq!(frame.len(), frame_len);

    let (coded, _ncw) = frame::code_frame(&frame);
    let mut chips = Vec::with_capacity(coded.len() * 8 * profile.repeats);
    for &b in &coded {
        for bit_i in 0..8 {
            let bit = b & (1 << (7 - bit_i)) != 0;
            for _ in 0..profile.repeats {
                chips.push(bit);
            }
        }
    }
    let positions = car.payload_positions(&seed, chips.len());
    if positions.len() != chips.len() {
        return Err(Error::new(ErrorKind::Internal, "placement short"));
    }
    let dithers = dithers_for(chips.len(), profile.delta, Some(&seed));
    car.embed_chips(&positions, &chips, &dithers, profile.delta)?;

    let boot_coded = encode_bootstrap(&bootstrap);
    let mut boot_chips = Vec::with_capacity(BOOTSTRAP_CHIPS);
    for &b in &boot_coded {
        for bit_i in 0..8 {
            boot_chips.push(b & (1 << (7 - bit_i)) != 0);
        }
    }
    let boot_pos = car.bootstrap_positions();
    let boot_dithers = dithers_for(BOOTSTRAP_CHIPS, profile.delta, None);
    car.embed_chips(&boot_pos, &boot_chips, &boot_dithers, profile.delta)?;

    jpeg_signal::encode_jpeg(&car)
}

/// Extract the message using one recipient's private key and the shared passphrase.
pub fn extract(jpeg: &[u8], passphrase: &[u8], private_key: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let car = jpeg_signal::decode_image(jpeg)?;
    check_dimensions(&car)?;
    let (bootstrap, _) = read_bootstrap(&car)?;
    let profile = Profile::from_id(bootstrap.profile)?;
    let frame_len = bootstrap.frame_len as usize;
    let needed = profile.payload_chips_for(frame_len);
    let available = car.total_positions() - BOOTSTRAP_CHIPS;
    if frame_len < FRAME_HEADER_LEN + envelope::ENVELOPE_OVERHEAD || needed > available {
        return Err(Error::new(ErrorKind::UncorrectableSignal, "bootstrap frame length out of bounds"));
    }
    let ncw = needed / (RS_N * 8 * profile.repeats);
    let positions = car.payload_positions(&bootstrap.seed, needed);
    let dithers = dithers_for(needed, profile.delta, Some(&bootstrap.seed));
    let soft = car.read_chips(&positions, &dithers, profile.delta);
    let frame = frame::decode_frame(&soft, ncw, profile.repeats, ERASURE_THRESHOLD)?;
    let plain = bootstrap.plain();
    let passphrase = Zeroizing::new(passphrase.to_vec());
    for recipient in [Recipient::Sender, Recipient::Receiver] {
        match envelope::open(&frame, &passphrase, recipient, private_key, &plain) {
            Ok(opened) => return Ok(Zeroizing::new(opened.message)),
            Err(e) if e.kind == ErrorKind::Authentication || e.kind == ErrorKind::BadKey => continue,
            Err(e) => return Err(e),
        }
    }
    Err(Error::new(ErrorKind::Authentication, "wrong private key or passphrase, or the payload is damaged"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic synthetic test image (gradient + xorshift noise).
    pub fn sample_jpeg(w: u16, h: u16) -> Vec<u8> {
        let mut rgb = Vec::with_capacity((w as usize) * (h as usize) * 3);
        let mut state = 0x9E3779B97F4A7C15u64;
        for y in 0..h {
            for x in 0..w {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                let n = ((state >> 33) % 17) as i32 - 8;
                let g = 128 + 60 * ((x as i32 * 3 + y as i32) % 120) / 120;
                rgb.push((g + n).clamp(0, 255) as u8);
                rgb.push((100 + n).clamp(0, 255) as u8);
                rgb.push(((x * 255 / w) as i32 + n).clamp(0, 255) as u8);
            }
        }
        let mut out = Vec::new();
        let enc = jpeg_encoder::Encoder::new(&mut out, 90);
        enc.encode(&rgb, w, h, jpeg_encoder::ColorType::Rgb).unwrap();
        out
    }

    #[test]
    fn end_to_end_roundtrip_and_recompression() {
        let src = sample_jpeg(640, 640);
        let sender = keys::generate().unwrap();
        let receiver = keys::generate().unwrap();
        let msg = "Top secret 👨‍👩‍👧‍👦 — ünïcode\nline two ✓".as_bytes();
        let embedded = embed(&src, msg, b"pass phrase 1", &sender.public, &receiver.public, Profile::BALANCED).unwrap();
        assert_ne!(embedded, src);
        for key in [&sender.private, &receiver.private] {
            let out = extract(&embedded, b"pass phrase 1", key).unwrap();
            assert_eq!(out.as_slice(), msg);
        }
        assert!(extract(&embedded, b"wrong passphr", &sender.private).is_err());
        assert!(extract(&src, b"pass phrase 1", &sender.private).is_err());
        for q in [95u8, 85, 75, 50] {
            let re = jpeg_signal::recompress(&embedded, q).unwrap();
            let out = extract(&re, b"pass phrase 1", &receiver.private);
            assert!(out.is_ok(), "recovery failed at quality {q}: {:?}", out.err());
            assert_eq!(out.unwrap().as_slice(), msg);
        }
    }

    #[test]
    fn capacity_is_refused_before_output() {
        let src = sample_jpeg(256, 256);
        let sender = keys::generate().unwrap();
        let receiver = keys::generate().unwrap();
        let big = vec![b'a'; 20_000];
        let err = embed(&src, &big, b"pass phrase 1", &sender.public, &receiver.public, Profile::BALANCED).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Capacity);
    }
}

