//! Payload framing, bootstrap, interleaving and soft-decision combining (format v3).
//!
//! Bootstrap (public, 48 bytes, little-endian):
//!   magic "VLC1" | version u8 (=3) | profile u8 | coverage u8 | repeats u8 |
//!   mode u8 (bit 0 = gated/strong, bit 7 = graph placement) | code u8 (RS data bytes k) |
//!   blocks_w u16 | blocks_h u16 | frame_len u32 | seed[26] | crc32
//! It is protected by RS(255,48). Each coded byte occupies the eight lowest slots
//! of one block, and every 32x32-block sub-tile carries a full copy, so a block
//! that cannot carry chips (flat sky, paper) costs one absent copy of a byte
//! rather than a random error in many bytes.
//!
//! Frame: frame_len u32 LE | envelope | crc32(envelope). The frame is split into
//! RS(255,k) codewords (k from the bootstrap, chosen at embed time so that the
//! positions the perceptual gate has to skip fit the erasure budget); coded byte
//! (codeword c, index j) is placed at linear index j*ncw + c so that bytes of
//! one codeword are spread across the image. Each coded byte is 8 chips (MSB
//! first); each chip is repeated `repeats` times at consecutive payload positions.
//!
//! Chips may be *absent* (outside the received image, or skipped by the
//! perceptual gate). Combining ignores absent chips; a byte whose every repeat
//! of some bit is absent is an erasure. Decoding tries hard decisions first and
//! only then adds erasures, so intact bytes are never thrown away by a
//! confidence heuristic.

use crate::error::{Error, ErrorKind, Result};
use crate::prng::Prng;
use crate::rs::Rs;
use crc32fast::Hasher;
use std::sync::OnceLock;

pub const BOOT_MAGIC: &[u8; 4] = b"VLC1";
pub const BOOT_VERSION: u8 = 3;
pub const BOOT_PLAIN_LEN: usize = 48;
pub const BOOT_SEED_LEN: usize = 26;
pub const RS_N: usize = 255;
pub const FRAME_HEADER_LEN: usize = 8;
pub const BOOTSTRAP_CHIPS: usize = RS_N * 8;
/// RS(255,k) data bytes per codeword, highest rate first. The embedder picks
/// the first entry whose erasure budget covers the positions the gate skips.
pub const CODE_KS: [usize; 4] = [191, 160, 128, 96];
pub use crate::jpeg_signal::{KNOWN_BYTES, KNOWN_CHIPS};
/// Bootstrap sub-tiles: a full copy of the 2040 public chips is placed in every
/// 32x32-block sub-tile (256x256 pixels), so the bootstrap does not depend on
/// the image size and survives crops (the decoder scans sub-tile offsets).
pub const SUB_TILE: usize = 32;
pub const SUB_BLOCKS: usize = SUB_TILE * SUB_TILE;
pub const MAX_REPEATS: usize = 8;

/// Public permutation of the 1024 blocks of a sub-tile: bootstrap byte `j`
/// lives in block `sub_block(j)`, bits in slots 0..8.
pub fn sub_block(j: usize) -> usize {
    static P: OnceLock<Vec<u16>> = OnceLock::new();
    let p = P.get_or_init(|| {
        let mut key = [0u8; 32];
        key[..4].copy_from_slice(BOOT_MAGIC);
        key[4] = b's';
        let perm = seeded_permutation(&key, SUB_BLOCKS);
        perm.into_iter().map(|v| v as u16).collect()
    });
    p[j] as usize
}

/// Sub-tile-relative (tx, ty, slot) of bootstrap chip `i`: chip `i` is bit
/// `i % 8` of coded byte `i / 8`, stored in slot `i % 8` of that byte's block.
pub fn bootstrap_chip(i: usize) -> (usize, usize, usize) {
    let b = sub_block(i / 8);
    (b % SUB_TILE, b / SUB_TILE, i % 8)
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Profile {
    pub id: u8,
    pub name: &'static str,
    /// Base QIM step; the per-slot step scales it with the slot's quantization weight.
    pub delta: f32,
    /// Minimum chip repetition.
    pub repeats: usize,
    /// Perceptual gating: a position is used only where the image's own
    /// coefficient in that slot is at least the chip step (contrast masking).
    pub gated: bool,
}

impl Profile {
    pub const INVISIBLE: Profile = Profile { id: 1, name: "invisible", delta: 48.0, repeats: 2, gated: true };
    pub const STRONG: Profile = Profile { id: 2, name: "strong", delta: 64.0, repeats: 2, gated: false };
    /// Higher redundancy and a slightly larger chip step for lossy social-media transcodes.
    /// Still perceptually gated; capacity is lower and recovery is not guaranteed.
    pub const WHATSAPP: Profile = Profile { id: 3, name: "whatsapp", delta: 56.0, repeats: 4, gated: true };
    pub const ALL: [Profile; 3] = [Profile::INVISIBLE, Profile::STRONG, Profile::WHATSAPP];

    pub fn from_id(id: u8) -> Result<Profile> {
        match id {
            1 => Ok(Profile::INVISIBLE),
            2 => Ok(Profile::STRONG),
            3 => Ok(Profile::WHATSAPP),
            _ => Err(Error::new(ErrorKind::UnsupportedVersion, format!("unknown profile id {id}"))),
        }
    }

    pub fn from_name(name: &str) -> Result<Profile> {
        match name {
            "invisible" => Ok(Profile::INVISIBLE),
            "strong" => Ok(Profile::STRONG),
            "whatsapp" => Ok(Profile::WHATSAPP),
            _ => Err(Error::new(ErrorKind::InvalidParameters, "profile must be invisible, strong or whatsapp")),
        }
    }

    pub fn mode_id(&self) -> u8 {
        if self.gated {
            0
        } else {
            1
        }
    }

    pub fn from_mode(id: u8) -> Result<bool> {
        // Bit 7 marks the graph-interleaved placement introduced by VeilCrypt 1.1.
        // The low bit retains the v3 gated/strong meaning, so old carriers remain readable.
        match id & 0x7f {
            0 => Ok(true),
            1 => Ok(false),
            _ => Err(Error::new(ErrorKind::UnsupportedVersion, format!("unknown mode {id}"))),
        }
    }

    /// Codewords needed for `frame_len` frame bytes at RS(255,k).
    pub fn codewords(frame_len: usize, k: usize) -> usize {
        (frame_len + k - 1) / k
    }

    /// Number of payload positions (walked, used or not) required for
    /// `frame_len` frame bytes: `repeats` copies per chip.
    pub fn chips_for(frame_len: usize, repeats: usize, k: usize) -> usize {
        Self::codewords(frame_len, k) * RS_N * 8 * repeats.max(1)
    }

    /// Capacity in frame bytes for `positions` payload positions at the
    /// highest-rate code and the profile's minimum repetition.
    pub fn frame_capacity_bytes(&self, positions: usize) -> usize {
        let bytes = positions / (8 * self.repeats);
        Self::codewords_min(bytes) * CODE_KS[0]
    }

    fn codewords_min(bytes: usize) -> usize {
        bytes / RS_N
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bootstrap {
    pub profile: u8,
    /// Perceptual gate as a rank: the share (percent) of blocks that carried
    /// chips, i.e. the most textured blocks of the source. 100 = every block.
    pub coverage: u8,
    /// Payload chip repetition (1..=15).
    pub repeats: u8,
    /// Bit 0: 0 = gated, 1 = every position; bit 7 selects graph placement.
    pub mode: u8,
    /// RS(255,k) data bytes per codeword (one of `CODE_KS`).
    pub code: u8,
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
        p[6] = self.coverage;
        p[7] = self.repeats;
        p[8] = self.mode;
        p[9] = self.code;
        p[10..12].copy_from_slice(&self.blocks_w.to_le_bytes());
        p[12..14].copy_from_slice(&self.blocks_h.to_le_bytes());
        p[14..18].copy_from_slice(&self.frame_len.to_le_bytes());
        p[18..44].copy_from_slice(&self.seed);
        let crc = crc32(&p[..44]);
        p[44..48].copy_from_slice(&crc.to_le_bytes());
        p
    }

    pub fn parse(p: &[u8]) -> Result<Bootstrap> {
        if p.len() != BOOT_PLAIN_LEN || &p[0..4] != BOOT_MAGIC || p[7] == 0 || p[7] > 15 || p[6] == 0 || p[6] > 100 {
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
        Profile::from_mode(p[8])?;
        if !CODE_KS.contains(&(p[9] as usize)) {
            return Err(Error::new(ErrorKind::UnsupportedVersion, format!("unknown code {}", p[9])));
        }
        Ok(Bootstrap {
            profile: p[5],
            coverage: p[6],
            repeats: p[7],
            mode: p[8],
            code: p[9],
            blocks_w: u16::from_le_bytes([p[10], p[11]]),
            blocks_h: u16::from_le_bytes([p[12], p[13]]),
            frame_len: u32::from_le_bytes([p[14], p[15], p[16], p[17]]),
            seed: p[18..44].try_into().unwrap(),
        })
    }

    pub fn gated(&self) -> bool {
        self.mode & 0x7f == 0
    }

    pub fn graph_interleaved(&self) -> bool {
        self.mode & 0x80 != 0
    }

    pub fn k(&self) -> usize {
        self.code as usize
    }

    /// 32-byte PRNG key for payload dither and placement.
    pub fn prng_key(&self) -> [u8; 32] {
        let mut k = [0u8; 32];
        k[..BOOT_SEED_LEN].copy_from_slice(&self.seed);
        // Reserved PRNG-key byte selects the placement walk. Zero means legacy
        // Fisher-Yates (v3); 0xA5 means keyed graph traversal (new embeds).
        if self.graph_interleaved() {
            k[31] = 0xA5;
        }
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

/// Combine repeated soft chips into hard bytes (public for diagnostics).
pub fn combine_bytes_public(chips: &[Option<SoftChip>]) -> (Vec<u8>, Vec<usize>) {
    combine_bytes(chips, 1)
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

pub fn code_frame(frame: &[u8], k: usize) -> (Vec<u8>, usize) {
    assert!(CODE_KS.contains(&k), "unsupported RS code");
    assert!(frame.len() <= u32::MAX as usize);
    let rs = Rs::new(RS_N, k);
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
pub fn decode_frame(soft: &[Option<SoftChip>], ncw: usize, repeats: usize, k: usize) -> Result<(Vec<u8>, FrameStats)> {
    let rs = Rs::new(RS_N, k);
    let expected = ncw * RS_N * 8 * repeats;
    if soft.len() != expected {
        return Err(Error::new(ErrorKind::UncorrectableSignal, "chip count mismatch"));
    }
    let (bytes, missing) = combine_bytes(soft, repeats);
    let confs = byte_confidences(soft, repeats);
    // The missing list is sorted by construction, but a linear contains() on every codeword
    // makes crafted low-coverage frames quadratic in the number of erased positions.
    let mut missing_at = vec![false; bytes.len()];
    for &position in &missing {
        missing_at[position] = true;
    }
    let budget = (rs.parity_len() - 1) as f64;
    let mut out = Vec::with_capacity(ncw * rs.k);
    let mut stats = FrameStats::default();
    for c in 0..ncw {
        let mut cw = vec![0u8; RS_N];
        let mut base_erasures = Vec::new();
        let mut base_mask = [false; RS_N];
        for j in 0..RS_N {
            let lin = j * ncw + c;
            cw[j] = bytes[lin];
            if missing_at[lin] {
                base_erasures.push(j);
                base_mask[j] = true;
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
                // An erased position consumes one erasure even when its hard decision was
                // already correct. Subtracting erasures from all changed bytes underflows
                // in that case and also understates the codeword's correction load.
                let e = f.iter().zip(cw.iter()).enumerate()
                    .filter(|(j, (a, b))| a != b && !base_mask[*j]).count();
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
                    let mut er_mask = [false; RS_N];
                    for &j in &er {
                        er_mask[j] = true;
                    }
                    if let Some(f) = rs.decode(&cw, &er) {
                        let e = f.iter().zip(cw.iter()).enumerate()
                            .filter(|(j, (a, b))| a != b && !er_mask[*j]).count();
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

/// Keyed graph walk over an implicit directed expander graph. Each vertex has
/// eight affine edges; the walk visits each vertex exactly once. This scatters
/// consecutive coded bits across distant carrier blocks while remaining fully
/// reproducible by the decoder. A keyed restart handles disconnected components.
pub fn graph_permutation(seed: &[u8; 32], n: usize) -> Vec<u32> {
    if n <= 1 { return (0..n as u32).collect(); }
    fn gcd(mut a: usize, mut b: usize) -> usize {
        while b != 0 { let r = a % b; a = b; b = r; }
        a
    }
    let mut rng = Prng::new(*seed, 0x4752_4150_4857_414C);
    let mut mul = [1usize; 8];
    let mut add = [0usize; 8];
    for i in 0..8 {
        loop {
            let a = (rng.next_u64() as usize % n).max(1);
            if gcd(a, n) == 1 { mul[i] = a; break; }
        }
        add[i] = rng.next_u64() as usize % n;
    }
    let mut remaining: Vec<usize> = (0..n).collect();
    let mut position: Vec<usize> = (0..n).collect();
    let mut out = Vec::with_capacity(n);
    let mut current = (rng.next_u64() as usize) % n;
    while !remaining.is_empty() {
        let at = position[current];
        let last = remaining.pop().unwrap();
        if at < remaining.len() {
            remaining[at] = last;
            position[last] = at;
        }
        position[current] = usize::MAX;
        out.push(current as u32);
        if remaining.is_empty() { break; }
        let start = (rng.next_u64() as usize) & 7;
        let mut next = None;
        for j in 0..8 {
            let e = (start + j) & 7;
            let candidate = ((mul[e] as u128 * current as u128 + add[e] as u128) % n as u128) as usize;
            if position[candidate] != usize::MAX { next = Some(candidate); break; }
        }
        current = next.unwrap_or_else(|| remaining[(rng.next_u64() as usize) % remaining.len()]);
    }
    out
}

/// Logical bit index -> physical DCT slot. Old v3 carriers used identity order;
/// graph-interleaved carriers derive an eight-slot permutation from the same key.
pub fn payload_bit_permutation(seed: &[u8; 32]) -> [usize; 8] {
    if seed[31] != 0xA5 { return [0, 1, 2, 3, 4, 5, 6, 7]; }
    let p = graph_permutation(seed, 8);
    let mut out = [0usize; 8];
    for (i, v) in p.into_iter().enumerate() { out[i] = v as usize; }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn graph_permutation_is_a_deterministic_bijection() {
        for n in [2usize, 3, 31, 1024, 4097] {
            let key = [0x5au8; 32];
            let a = graph_permutation(&key, n);
            let b = graph_permutation(&key, n);
            assert_eq!(a, b);
            let mut sorted = a.clone();
            sorted.sort_unstable();
            assert_eq!(sorted, (0..n as u32).collect::<Vec<_>>());
        }
        let bits = payload_bit_permutation(&[0xA5; 32]);
        let mut sorted_bits = bits;
        sorted_bits.sort_unstable();
        assert_eq!(sorted_bits, [0, 1, 2, 3, 4, 5, 6, 7]);
        assert_eq!(payload_bit_permutation(&[0; 32]), [0, 1, 2, 3, 4, 5, 6, 7]);
    }

    #[test]
    fn bootstrap_roundtrip_with_erasures_and_errors() {
        let bs = Bootstrap { profile: 1, coverage: 100, repeats: 2, mode: 0, code: 191, blocks_w: 128, blocks_h: 128, frame_len: 1426, seed: [7; 26] };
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
        let (coded, ncw) = code_frame(&frame, 191);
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
        let (out, stats) = decode_frame(&chips, ncw, repeats, 191).unwrap();
        assert_eq!(out, payload);
        assert_eq!(stats.worst_load, 0.0);
        // Correct bytes with LOW confidence must not cause failure (the v1 defect):
        // every chip is intact but sits near the decision boundary.
        let low: Vec<Option<SoftChip>> = chips.iter().map(|c| Some(SoftChip { bit: c.unwrap().bit, conf: 0.05 })).collect();
        assert!(decode_frame(&low, ncw, repeats, 191).is_ok());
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
        let (out, stats) = decode_frame(&damaged, ncw, repeats, 191).unwrap();
        assert_eq!(out, payload);
        assert!(stats.worst_load > 0.5);
        // Gated carriers skip many positions by design: RS(255,96) must
        // recover a frame from which 55% of the bytes are absent.
        let (coded, ncw) = code_frame(&frame, 96);
        let mut gated: Vec<Option<SoftChip>> = Vec::new();
        // Each repeat of each chip is skipped independently with p = 0.3:
        // a bit is lost with p^2 = 9%, a byte with 53% (budget: 62%).
        let mut rnd = 99u64;
        for &b in &coded {
            for bit_i in 0..8 {
                for _ in 0..repeats {
                    rnd = rnd.wrapping_mul(6364136223846793005).wrapping_add(1);
                    gated.push(if rnd >> 60 < 5 { None } else { Some(SoftChip { bit: b & (1 << (7 - bit_i)) != 0, conf: 1.0 }) });
                }
            }
        }
        let (out, _) = decode_frame(&gated, ncw, repeats, 96).unwrap();
        assert_eq!(out, payload);
    }
}
