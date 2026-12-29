//! Payload framing, bootstrap, interleaving and soft-decision combining (format v2).
//!
//! Bootstrap (public, 48 bytes, little-endian):
//!   magic "CWLP" | version u8 (=2) | profile u8 | slots u8 | flags u8 |
//!   blocks_w u16 | blocks_h u16 | frame_len u32 | seed[28] | crc32
//! It is protected by RS(255,48) and stored at seed-independent positions of the
//! canonical block grid, so the decoder can find it before knowing anything else.
//!
//! Frame: frame_len u32 LE | envelope | crc32(envelope). The frame is split into
//! RS(255,191) codewords; coded byte (codeword c, index j) is placed at linear
//! index j*ncw + c so that bytes of one codeword are spread across the image.
//! Each coded byte is 8 chips (MSB first); each chip is repeated `repeats` times
//! at consecutive payload positions.
//!
//! Chips may be *absent* (cropped away, outside the received image). Combining
//! ignores absent chips; a byte whose every repeat of some bit is absent is an
//! erasure. Decoding tries hard decisions first and only then adds erasures,
//! so intact bytes are never thrown away by a confidence heuristic.

use crate::error::{Error, ErrorKind, Result};
use crate::prng::Prng;
use crate::rs::Rs;
use crc32fast::Hasher;

pub const BOOT_MAGIC: &[u8; 4] = b"CWLP";
pub const BOOT_VERSION: u8 = 2;
pub const BOOT_PLAIN_LEN: usize = 48;
pub const BOOT_SEED_LEN: usize = 28;
pub const RS_N: usize = 255;
pub const FRAME_RS_K: usize = 191;
pub const FRAME_HEADER_LEN: usize = 8;
pub const BOOTSTRAP_CHIPS: usize = RS_N * 8;
pub use crate::jpeg_signal::{KNOWN_BYTES, KNOWN_CHIPS};
/// Bootstrap tiles: a full copy of the 2040 public chips is placed in every
/// 64x64-block tile, so the bootstrap does not depend on the image size and
/// survives crops (the decoder scans tile-relative offsets).
pub const TILE_BLOCKS: usize = 64;
pub const TILE_POSITIONS: usize = TILE_BLOCKS * TILE_BLOCKS * 10;

/// Tile-relative (tx, ty, slot) of bootstrap chip `i`. All eight chips of a
/// coded byte share one slot, so a slot that a transform makes unreliable turns
/// into whole-byte erasures instead of errors scattered through every byte.
pub fn bootstrap_chip(i: usize) -> (usize, usize, usize) {
    let p = i * TILE_POSITIONS / BOOTSTRAP_CHIPS;
    (p / 10 % TILE_BLOCKS, p / (10 * TILE_BLOCKS), (i / 8) % 10)
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Profile {
    pub id: u8,
    pub name: &'static str,
    /// Base QIM step; the per-slot step scales it with the slot's quantization weight.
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

    /// Capacity in frame bytes for a number of payload positions.
    pub fn frame_capacity_bytes(&self, payload_positions: usize) -> usize {
        let bytes = payload_positions / (8 * self.repeats);
        let ncw = bytes / RS_N;
        ncw * FRAME_RS_K
    }

    /// Number of payload chips (positions) required for `frame_len` frame bytes
    /// at `repeats` copies per chip.
    pub fn payload_chips_for(&self, frame_len: usize, repeats: usize) -> usize {
        let ncw = (frame_len + FRAME_RS_K - 1) / FRAME_RS_K;
        ncw * RS_N * 8 * repeats.max(1)
    }

    /// Repetition actually used: the profile minimum, raised to use spare
    /// positions (up to `max_repeats`) when the image has room.
    pub fn repeats_for(&self, frame_len: usize, available: usize, max_repeats: usize) -> usize {
        let ncw = (frame_len + FRAME_RS_K - 1) / FRAME_RS_K;
        let per_copy = ncw * RS_N * 8;
        let fits = available / per_copy.max(1);
        fits.min(max_repeats).max(self.repeats.max(1))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bootstrap {
    pub profile: u8,
    pub slots: u8,
    /// Payload chip repetition (1..=15), stored in the flags byte.
    pub repeats: u8,
    pub blocks_w: u16,
    pub blocks_h: u16,
    pub frame_len: u32,
    pub seed: [u8; BOOT_SEED_LEN],
}

impl Bootstrap {
    pub fn plain(&self) -> [u8; BOOT_PLAIN_LEN] {
        let mut p = [0u8; BOOT_PLAIN_LEN];
        p[0..4].copy_from_slice(BOOT_MAGIC);
        p[4] = BOOT_VERSION;
        p[5] = self.profile;
        p[6] = self.slots;
        p[7] = self.repeats;
        p[8..10].copy_from_slice(&self.blocks_w.to_le_bytes());
        p[10..12].copy_from_slice(&self.blocks_h.to_le_bytes());
        p[12..16].copy_from_slice(&self.frame_len.to_le_bytes());
        p[16..44].copy_from_slice(&self.seed);
        let crc = crc32(&p[..44]);
        p[44..48].copy_from_slice(&crc.to_le_bytes());
        p
    }

    pub fn parse(p: &[u8]) -> Result<Bootstrap> {
        if p.len() != BOOT_PLAIN_LEN || &p[0..4] != BOOT_MAGIC || p[7] == 0 {
            return Err(Error::new(ErrorKind::BootstrapMissing, "bootstrap magic mismatch"));
        }
        if p[4] != BOOT_VERSION {
            return Err(Error::new(ErrorKind::UnsupportedVersion, format!("bootstrap version {}", p[4])));
        }
        let stored = u32::from_le_bytes([p[44], p[45], p[46], p[47]]);
        if stored != crc32(&p[..44]) {
            return Err(Error::new(ErrorKind::BootstrapMissing, "bootstrap crc mismatch"));
        }
        Profile::from_id(p[5])?;
        Ok(Bootstrap {
            profile: p[5],
            slots: p[6],
            repeats: p[7],
            blocks_w: u16::from_le_bytes([p[8], p[9]]),
            blocks_h: u16::from_le_bytes([p[10], p[11]]),
            frame_len: u32::from_le_bytes([p[12], p[13], p[14], p[15]]),
            seed: p[16..44].try_into().unwrap(),
        })
    }

    /// 32-byte PRNG key for payload dither and placement.
    pub fn prng_key(&self) -> [u8; 32] {
        let mut k = [0u8; 32];
        k[..BOOT_SEED_LEN].copy_from_slice(&self.seed);
        k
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

/// Number of known header chips (max KNOWN_CHIPS) that a candidate placement
/// reproduces. Random placements score about half.
pub fn known_score(chips: &[Option<SoftChip>]) -> u32 {
    let mut score = 0;
    for (i, c) in chips.iter().take(KNOWN_CHIPS).enumerate() {
        if let Some(c) = c {
            let want = KNOWN_BYTES[i / 8] & (1 << (7 - i % 8)) != 0;
            if c.bit == want {
                score += 1;
            }
        }
    }
    score
}

/// Number of magic bits (max 32) that a candidate placement reproduces. A cheap
/// pre-filter for the geometric search: random placements score ~16.
pub fn bootstrap_magic_score(chips: &[Option<SoftChip>]) -> u32 {
    let mut score = 0;
    let mut seen = 0;
    for (i, b) in BOOT_MAGIC.iter().enumerate() {
        for bit_i in 0..8 {
            let want = b & (1 << (7 - bit_i)) != 0;
            if let Some(c) = chips.get(i * 8 + bit_i) {
                if let Some(c) = c {
                    seen += 1;
                    if c.bit == want {
                        score += 1;
                    }
                }
            }
        }
    }
    if seen < 24 {
        0
    } else {
        score
    }
}

/// Decode the bootstrap from 2040 soft chips (some may be absent).
pub fn decode_bootstrap(chips: &[Option<SoftChip>]) -> Result<(Bootstrap, usize)> {
    if chips.len() != BOOTSTRAP_CHIPS {
        return Err(Error::new(ErrorKind::BootstrapMissing, "image too small for bootstrap"));
    }
    let rs = Rs::new(RS_N, BOOT_PLAIN_LEN);
    let (bytes, erasures) = combine_bytes(chips, 1);
    let cw = rs
        .decode(&bytes, &erasures)
        .ok_or_else(|| Error::new(ErrorKind::BootstrapMissing, "bootstrap not found or uncorrectable"))?;
    let corrected = cw.iter().zip(bytes.iter()).filter(|(a, b)| a != b).count();
    let bs = Bootstrap::parse(&cw[..BOOT_PLAIN_LEN])?;
    Ok((bs, corrected))
}

/// Combine repeated soft chips into hard bytes. Returns the bytes and the
/// indices of bytes with at least one bit that has no chip at all.
fn combine_bytes(chips: &[Option<SoftChip>], repeats: usize) -> (Vec<u8>, Vec<usize>) {
    let mut out = Vec::with_capacity(chips.len() / (8 * repeats));
    let mut erasures = Vec::new();
    for (byte_i, byte_chips) in chips.chunks_exact(8 * repeats).enumerate() {
        let mut b = 0u8;
        let mut missing = false;
        for bit_i in 0..8 {
            let mut s = 0f32;
            let mut n = 0;
            for r in 0..repeats {
                if let Some(c) = byte_chips[bit_i * repeats + r] {
                    s += if c.bit { c.conf } else { -c.conf };
                    n += 1;
                }
            }
            if n == 0 {
                missing = true;
            } else if s > 0.0 {
                b |= 1 << (7 - bit_i);
            }
        }
        if missing {
            erasures.push(byte_i);
        }
        out.push(b);
    }
    (out, erasures)
}

/// Per-byte confidence: the smallest normalized bit margin in the byte.
fn byte_confidences(chips: &[Option<SoftChip>], repeats: usize) -> Vec<f32> {
    let mut out = Vec::with_capacity(chips.len() / (8 * repeats));
    for byte_chips in chips.chunks_exact(8 * repeats) {
        let mut min_s = f32::MAX;
        for bit_i in 0..8 {
            let mut s = 0f32;
            let mut n = 0;
            for r in 0..repeats {
                if let Some(c) = byte_chips[bit_i * repeats + r] {
                    s += if c.bit { c.conf } else { -c.conf };
                    n += 1;
                }
            }
            min_s = min_s.min(if n == 0 { 0.0 } else { s.abs() / n as f32 });
        }
        out.push(min_s);
    }
    out
}

pub fn code_frame(frame: &[u8]) -> (Vec<u8>, usize) {
    assert!(frame.len() <= u32::MAX as usize);
    let rs = Rs::new(RS_N, FRAME_RS_K);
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

/// Decoding statistics used by the embed-time verification.
#[derive(Debug, Clone, Copy, Default)]
pub struct FrameStats {
    /// Largest error/erasure load of any codeword, as a fraction of the RS budget.
    pub worst_load: f64,
    /// Codewords that needed the erasure pass to decode.
    pub erasure_codewords: usize,
}

/// Returns the frame (header + envelope + crc) after RS decoding.
pub fn decode_frame(soft: &[Option<SoftChip>], ncw: usize, repeats: usize) -> Result<(Vec<u8>, FrameStats)> {
    let rs = Rs::new(RS_N, FRAME_RS_K);
    let expected = ncw * RS_N * 8 * repeats;
    if soft.len() != expected {
        return Err(Error::new(ErrorKind::UncorrectableSignal, "chip count mismatch"));
    }
    let (bytes, missing) = combine_bytes(soft, repeats);
    let confs = byte_confidences(soft, repeats);
    let budget = (rs.parity_len() - 1) as f64;
    let mut out = Vec::with_capacity(ncw * rs.k);
    let mut stats = FrameStats::default();
    for c in 0..ncw {
        let mut cw = vec![0u8; RS_N];
        let mut base_erasures = Vec::new();
        for j in 0..RS_N {
            let lin = j * ncw + c;
            cw[j] = bytes[lin];
            if missing.contains(&lin) {
                base_erasures.push(j);
            }
        }
        let synd = rs.syndrome_weight(&cw);
        let (fixed, load, used_erasures) = if synd == 0 && base_erasures.is_empty() {
            (cw.clone(), 0.0, false)
        } else {
            // Pass 1: hard decisions plus geometric erasures only.
            let mut best: Option<(Vec<u8>, f64)> = None;
            let mut used = false;
            if let Some(f) = rs.decode(&cw, &base_erasures) {
                let e = f.iter().zip(cw.iter()).filter(|(a, b)| a != b).count() - base_erasures.len();
                best = Some((f, (2 * e + base_erasures.len()) as f64));
            } else {
                // Pass 2: add low-confidence bytes as erasures, widening the net.
                for threshold in [0.3f32, 0.5, 0.7, 0.9] {
                    let mut er = base_erasures.clone();
                    for j in 0..RS_N {
                        let lin = j * ncw + c;
                        if confs[lin] < threshold && !er.contains(&j) {
                            er.push(j);
                        }
                    }
                    er.sort_unstable();
                    er.dedup();
                    if er.len() > rs.parity_len() {
                        break;
                    }
                    if let Some(f) = rs.decode(&cw, &er) {
                        let e = f.iter().zip(cw.iter()).filter(|(a, b)| a != b).count() - er.len();
                        best = Some((f, (2 * e + er.len()) as f64));
                        used = true;
                        break;
                    }
                }
            }
            let (f, load) = best.ok_or_else(|| Error::new(ErrorKind::UncorrectableSignal, format!("codeword {c} uncorrectable")))?;
            (f, load, used)
        };
        stats.worst_load = stats.worst_load.max(load / budget);
        stats.erasure_codewords += used_erasures as usize;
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
    Ok((out[4..4 + env_len].to_vec(), stats))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bootstrap_roundtrip_with_erasures_and_errors() {
        let bs = Bootstrap { profile: 1, slots: 10, repeats: 2, blocks_w: 128, blocks_h: 128, frame_len: 2507, seed: [7; 28] };
        let coded = encode_bootstrap(&bs);
        let chips: Vec<Option<SoftChip>> = coded
            .iter()
            .flat_map(|b| (0..8).map(move |i| b & (1 << (7 - i)) != 0))
            .map(|bit| Some(SoftChip { bit, conf: 1.0 }))
            .collect();
        assert_eq!(bootstrap_magic_score(&chips), 32);
        let (out, corrected) = decode_bootstrap(&chips).unwrap();
        assert_eq!(out, bs);
        assert_eq!(corrected, 0);
        // 40 byte errors and 60 absent bytes are both inside the RS(255,48) budget.
        let mut damaged = chips.clone();
        for i in 0..40 {
            for k in 0..8 {
                damaged[i * 8 + k] = Some(SoftChip { bit: !damaged[i * 8 + k].unwrap().bit, conf: 1.0 });
            }
        }
        for i in 100..160 {
            for k in 0..8 {
                damaged[i * 8 + k] = None;
            }
        }
        let (out, _) = decode_bootstrap(&damaged).unwrap();
        assert_eq!(out, bs);
        // A random image scores at most a few magic bits above chance.
        let mut rnd = 12345u64;
        let random: Vec<Option<SoftChip>> = (0..BOOTSTRAP_CHIPS)
            .map(|_| {
                rnd = rnd.wrapping_mul(6364136223846793005).wrapping_add(1);
                Some(SoftChip { bit: rnd >> 63 & 1 == 1, conf: 1.0 })
            })
            .collect();
        assert!(bootstrap_magic_score(&random) < 29);
        assert!(decode_bootstrap(&random).is_err());
    }

    #[test]
    fn frame_hard_first_then_erasures() {
        let payload: Vec<u8> = (0..600u32).map(|i| i as u8).collect();
        let mut frame = Vec::new();
        frame.extend_from_slice(&((payload.len() + 8) as u32).to_le_bytes());
        frame.extend_from_slice(&payload);
        frame.extend_from_slice(&crc32(&payload).to_le_bytes());
        let (coded, ncw) = code_frame(&frame);
        let repeats = 2;
        let mut chips: Vec<Option<SoftChip>> = Vec::new();
        for &b in &coded {
            for bit_i in 0..8 {
                let bit = b & (1 << (7 - bit_i)) != 0;
                for _ in 0..repeats {
                    chips.push(Some(SoftChip { bit, conf: 1.0 }));
                }
            }
        }
        // decode_frame returns the envelope part (frame without its length prefix).
        let (out, stats) = decode_frame(&chips, ncw, repeats).unwrap();
        assert_eq!(out, payload);
        assert_eq!(stats.worst_load, 0.0);
        // Correct bytes with LOW confidence must not cause failure (the v1 defect):
        // every chip is intact but sits near the decision boundary.
        let low: Vec<Option<SoftChip>> = chips.iter().map(|c| Some(SoftChip { bit: c.unwrap().bit, conf: 0.05 })).collect();
        assert!(decode_frame(&low, ncw, repeats).is_ok());
        // Flip 20 bytes per codeword and remove 10: 2*20 + 10 <= 64.
        let mut damaged = chips.clone();
        for c in 0..ncw {
            for j in 0..20 {
                let lin = (j * 5 + 3) % RS_N * ncw + c;
                for bit_i in 0..8 {
                    for r in 0..repeats {
                        let idx = (lin * 8 + bit_i) * repeats + r;
                        damaged[idx] = Some(SoftChip { bit: !damaged[idx].unwrap().bit, conf: 1.0 });
                    }
                }
            }
            for j in 0..10 {
                let lin = (j * 7 + 100) % RS_N * ncw + c;
                for bit_i in 0..8 {
                    for r in 0..repeats {
                        damaged[(lin * 8 + bit_i) * repeats + r] = None;
                    }
                }
            }
        }
        let (out, stats) = decode_frame(&damaged, ncw, repeats).unwrap();
        assert_eq!(out, payload);
        assert!(stats.worst_load > 0.5);
    }
}
