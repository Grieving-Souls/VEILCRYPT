//! Payload framing, bootstrap, interleaving and soft-decision combining.
//!
//! Bootstrap (public, 48 bytes, little-endian):
//!   magic "CWLP" | version u8 | profile u8 | reserved u16 | frame_len u32 | seed[32] | crc32
//! It is protected by RS(255,48) and stored at seed-independent positions.
//!
//! Frame: frame_len u32 LE | envelope | crc32(envelope). The frame is split into
//! RS(255,191) codewords; coded byte (codeword c, index j) is placed at linear
//! index j*ncw + c so that bytes of one codeword are spread across the image.
//! Each coded byte is 8 chips (MSB first); each chip is repeated `repeats` times
//! at consecutive payload positions.

use crate::error::{Error, ErrorKind, Result};
use crate::prng::Prng;
use crate::rs::Rs;
use crc32fast::Hasher;

pub const BOOT_MAGIC: &[u8; 4] = b"CWLP";
pub const BOOT_PLAIN_LEN: usize = 48;
pub const RS_N: usize = 255;
pub const FRAME_HEADER_LEN: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Profile {
    pub id: u8,
    pub name: &'static str,
    pub delta: f32,
    pub repeats: usize,
}

impl Profile {
    pub const BALANCED: Profile = Profile { id: 1, name: "balanced", delta: 64.0, repeats: 2 };
    pub const ROBUST: Profile = Profile { id: 2, name: "robust", delta: 96.0, repeats: 4 };

    pub fn from_id(id: u8) -> Result<Profile> {
        match id {
            1 => Ok(Profile::BALANCED),
            2 => Ok(Profile::ROBUST),
            _ => Err(Error::new(ErrorKind::UnsupportedVersion, format!("unknown profile id {id}"))),
        }
    }

    pub fn from_name(name: &str) -> Result<Profile> {
        match name {
            "balanced" => Ok(Profile::BALANCED),
            "robust" => Ok(Profile::ROBUST),
            _ => Err(Error::new(ErrorKind::InvalidParameters, "profile must be balanced or robust")),
        }
    }

    /// Capacity in frame bytes for a number of payload chips.
    pub fn frame_capacity_bytes(&self, payload_chips: usize) -> usize {
        let bytes = payload_chips / (8 * self.repeats);
        let ncw = bytes / RS_N;
        ncw * (RS_N - 64)
    }

    /// Number of payload chips required for `frame_len` frame bytes.
    pub fn payload_chips_for(&self, frame_len: usize) -> usize {
        let ncw = (frame_len + (RS_N - 64) - 1) / (RS_N - 64);
        ncw * RS_N * 8 * self.repeats
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bootstrap {
    pub version: u8,
    pub profile: u8,
    pub frame_len: u32,
    pub seed: [u8; 32],
}

impl Bootstrap {
    pub fn plain(&self) -> [u8; BOOT_PLAIN_LEN] {
        let mut p = [0u8; BOOT_PLAIN_LEN];
        p[0..4].copy_from_slice(BOOT_MAGIC);
        p[4] = self.version;
        p[5] = self.profile;
        p[8..12].copy_from_slice(&self.frame_len.to_le_bytes());
        p[12..44].copy_from_slice(&self.seed);
        let crc = crc32(&p[..44]);
        p[44..48].copy_from_slice(&crc.to_le_bytes());
        p
    }

    pub fn parse(p: &[u8]) -> Result<Bootstrap> {
        if p.len() != BOOT_PLAIN_LEN || &p[0..4] != BOOT_MAGIC || p[6] != 0 || p[7] != 0 {
            return Err(Error::new(ErrorKind::BootstrapMissing, "bootstrap magic mismatch"));
        }
        if p[4] != 1 {
            return Err(Error::new(ErrorKind::UnsupportedVersion, format!("bootstrap version {}", p[4])));
        }
        let stored = u32::from_le_bytes([p[44], p[45], p[46], p[47]]);
        if stored != crc32(&p[..44]) {
            return Err(Error::new(ErrorKind::BootstrapMissing, "bootstrap crc mismatch"));
        }
        Profile::from_id(p[5])?;
        Ok(Bootstrap {
            version: p[4],
            profile: p[5],
            frame_len: u32::from_le_bytes([p[8], p[9], p[10], p[11]]),
            seed: p[12..44].try_into().unwrap(),
        })
    }
}

pub fn crc32(data: &[u8]) -> u32 {
    let mut h = Hasher::new();
    h.update(data);
    h.finalize()
}

/// A soft chip decision: bit and confidence in [0,1] (0 = on a decision boundary).
#[derive(Debug, Clone, Copy)]
pub struct SoftChip {
    pub bit: bool,
    pub conf: f32,
}

pub fn encode_bootstrap(bs: &Bootstrap) -> [u8; RS_N] {
    let rs = Rs::new(RS_N, BOOT_PLAIN_LEN);
    let mut data = [0u8; BOOT_PLAIN_LEN];
    data.copy_from_slice(&bs.plain());
    let cw = rs.encode(&data);
    cw.try_into().unwrap()
}

/// Decode the bootstrap from 2040 soft chips. Errors in up to 103 bytes are corrected.
pub fn decode_bootstrap(chips: &[SoftChip]) -> Result<Bootstrap> {
    if chips.len() != RS_N * 8 {
        return Err(Error::new(ErrorKind::BootstrapMissing, "image too small for bootstrap"));
    }
    let bytes = hard_bytes(chips, 1);
    let rs = Rs::new(RS_N, BOOT_PLAIN_LEN);
    let cw = rs
        .decode(&bytes, &[])
        .ok_or_else(|| Error::new(ErrorKind::BootstrapMissing, "bootstrap not found or uncorrectable"))?;
    Bootstrap::parse(&cw[..BOOT_PLAIN_LEN])
}

fn hard_bytes(chips: &[SoftChip], repeats: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(chips.len() / (8 * repeats));
    for byte_chips in chips.chunks_exact(8 * repeats) {
        let mut b = 0u8;
        for bit_i in 0..8 {
            let mut s = 0f32;
            for r in 0..repeats {
                let c = byte_chips[bit_i * repeats + r];
                s += if c.bit { c.conf } else { -c.conf };
            }
            if s > 0.0 {
                b |= 1 << (7 - bit_i);
            }
        }
        out.push(b);
    }
    out
}

pub fn code_frame(frame: &[u8]) -> (Vec<u8>, usize) {
    assert!(frame.len() <= u32::MAX as usize);
    let rs = Rs::new(RS_N, RS_N - 64);
    let ncw = (frame.len() + rs.k - 1) / rs.k;
    let mut coded = vec![0u8; ncw * RS_N];
    for (c, chunk) in frame.chunks(rs.k).enumerate() {
        let mut data = vec![0u8; rs.k];
        data[..chunk.len()].copy_from_slice(chunk);
        let cw = rs.encode(&data);
        for (j, &b) in cw.iter().enumerate() {
            coded[j * ncw + c] = b;
        }
    }
    (coded, ncw)
}

/// Returns the frame (header + envelope + crc) after RS decoding.
pub fn decode_frame(soft: &[SoftChip], ncw: usize, repeats: usize, erasure_threshold: f32) -> Result<Vec<u8>> {
    let rs = Rs::new(RS_N, RS_N - 64);
    let expected = ncw * RS_N * 8 * repeats;
    if soft.len() != expected {
        return Err(Error::new(ErrorKind::UncorrectableSignal, "chip count mismatch"));
    }
    let mut bytes = vec![0u8; ncw * RS_N];
    let mut confs = vec![0f32; ncw * RS_N];
    for (lin, ch) in soft.chunks_exact(8 * repeats).enumerate() {
        let mut b = 0u8;
        let mut min_s = f32::MAX;
        for bit_i in 0..8 {
            let mut s = 0f32;
            for r in 0..repeats {
                let c = ch[bit_i * repeats + r];
                s += if c.bit { c.conf } else { -c.conf };
            }
            if s > 0.0 {
                b |= 1 << (7 - bit_i);
            }
            min_s = min_s.min(s.abs() / repeats as f32);
        }
        bytes[lin] = b;
        confs[lin] = min_s;
    }
    let mut out = Vec::with_capacity(ncw * rs.k);
    for c in 0..ncw {
        let mut cw = vec![0u8; RS_N];
        let mut erasures = Vec::new();
        for j in 0..RS_N {
            let lin = j * ncw + c;
            cw[j] = bytes[lin];
            if confs[lin] < erasure_threshold {
                erasures.push(j);
            }
        }
        let fixed = rs
            .decode(&cw, &erasures)
            .ok_or_else(|| Error::new(ErrorKind::UncorrectableSignal, format!("codeword {c} uncorrectable")))?;
        out.extend_from_slice(&fixed[..rs.k]);
    }
    // frame_len counts the whole frame: len(4) | envelope | crc(4)
    let frame_len = u32::from_le_bytes([out[0], out[1], out[2], out[3]]) as usize;
    if frame_len < 8 || frame_len > out.len() {
        return Err(Error::new(ErrorKind::UncorrectableSignal, "frame length out of bounds"));
    }
    let env_len = frame_len - 8;
    let stored_crc = u32::from_le_bytes([out[4 + env_len], out[5 + env_len], out[6 + env_len], out[7 + env_len]]);
    if crc32(&out[4..4 + env_len]) != stored_crc {
        return Err(Error::new(ErrorKind::UncorrectableSignal, "frame crc mismatch"));
    }
    Ok(out[4..4 + env_len].to_vec())
}

/// Dither value in [0, delta) for payload chip `index`.
pub fn payload_dither(seed: &[u8; 32], index: usize, delta: f32) -> f32 {
    let mut key = *seed;
    key[0] ^= 0xD1;
    key[1] ^= 0x7E;
    let mut r = Prng::new(key, index as u64);
    (r.next_u64() >> 40) as f32 / 16777216.0 * delta
}

/// Dither value for bootstrap chip `index` (fixed key: the bootstrap is public).
pub fn bootstrap_dither(index: usize, delta: f32) -> f32 {
    let mut key = [0u8; 32];
    key[..4].copy_from_slice(BOOT_MAGIC);
    let mut r = Prng::new(key, index as u64);
    (r.next_u64() >> 40) as f32 / 16777216.0 * delta
}

/// Deterministic Fisher–Yates permutation of 0..n keyed by the locator seed.
pub fn seeded_permutation(seed: &[u8; 32], n: usize) -> Vec<u32> {
    let mut perm: Vec<u32> = (0..n as u32).collect();
    let mut r = Prng::new(*seed, 0x5EE0_EDD1);
    for i in (1..n).rev() {
        let j = (r.next_u64() % (i as u64 + 1)) as usize;
        perm.swap(i, j);
    }
    perm
}
