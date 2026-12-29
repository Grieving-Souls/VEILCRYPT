//! JPEG signal codec v2: quantization-index modulation (QIM) on ten low/mid-frequency
//! luminance DCT coefficients per 8x8 block, keyed dither, soft decisions.
//!
//! Differences from v1 (see docs/FORMAT-v2.md):
//! * everything works in the native luma plane; chroma is kept and only desaturated
//!   where the chip pattern would leave the RGB gamut;
//! * blocks near black or white are given headroom by shifting their DC term, so
//!   documents and screenshots are valid carriers instead of dead ones;
//! * slots are chosen by their JPEG quantization step and each slot gets a step
//!   proportional to it, so all slots hit their error cliff at the same quality;
//! * the canonical block grid is described by the bootstrap; the reader can rebuild
//!   it from a resized, cropped, rotated or flipped image (`resample`/`Grid`).

use crate::error::{Error, ErrorKind, Result};
use crate::frame::{bootstrap_chip, bootstrap_dither, payload_dither, seeded_permutation, SoftChip, BOOTSTRAP_CHIPS, TILE_BLOCKS};
use zune_core::colorspace::ColorSpace;
use zune_core::options::DecoderOptions;
use zune_jpeg::JpegDecoder;
use jpeg_encoder::{ColorType, Encoder};
use std::sync::OnceLock;

/// Slot `s` is DCT coefficient `(u, v)`; `u` is the vertical, `v` the horizontal
/// frequency index (row/column of the coefficient matrix).
pub const SLOTS: [(usize, usize); 10] = [(0, 2), (2, 0), (0, 3), (3, 0), (1, 1), (1, 2), (2, 1), (2, 2), (1, 3), (3, 1)];
pub const SLOTS_PER_BLOCK: usize = SLOTS.len();
/// libjpeg Annex-K luma quantization step of each slot (quality 50 reference).
pub const SLOT_Q: [u8; SLOTS_PER_BLOCK] = [10, 14, 16, 14, 12, 14, 13, 16, 19, 17];
/// Slots are stepped by `delta * max(0.75, Q / Q_REF)`.
pub const Q_REF: f32 = 16.0;
pub const MAX_DIM: u32 = 8192;
pub const MIN_BLOCKS: usize = 32;
pub const ENCODE_QUALITY: u8 = 95;
/// Luma headroom kept for clipping (JPEG AC quantization ringing at low quality).
pub const CLIP_MARGIN: f32 = 12.0;

pub struct Carrier {
    pub w: usize,
    pub h: usize,
    pub bw: usize,
    pub bh: usize,
    /// Luma plane, full resolution, values in [0, 255].
    pub y: Vec<f32>,
    /// Chroma planes, full resolution, centred at 128.
    pub cb: Vec<f32>,
    pub cr: Vec<f32>,
}

fn dct_matrix() -> &'static [[f32; 8]; 8] {
    static T: OnceLock<[[f32; 8]; 8]> = OnceLock::new();
    T.get_or_init(|| {
        let mut t = [[0f32; 8]; 8];
        for m in 0..8 {
            let c = if m == 0 { (0.125f32).sqrt() } else { (0.25f32).sqrt() };
            for n in 0..8 {
                t[m][n] = c * ((std::f32::consts::PI / 16.0) * ((2 * n + 1) as f32) * (m as f32)).cos();
            }
        }
        t
    })
}

pub fn fdct(p: &[[f32; 8]; 8]) -> [[f32; 8]; 8] {
    let t = dct_matrix();
    let mut tmp = [[0f32; 8]; 8];
    for y in 0..8 {
        for m in 0..8 {
            let mut s = 0.0;
            for x in 0..8 {
                s += p[y][x] * t[m][x];
            }
            tmp[y][m] = s;
        }
    }
    let mut out = [[0f32; 8]; 8];
    for m in 0..8 {
        for n in 0..8 {
            let mut s = 0.0;
            for y in 0..8 {
                s += tmp[y][n] * t[m][y];
            }
            out[m][n] = s;
        }
    }
    out
}

pub fn idct(c: &[[f32; 8]; 8]) -> [[f32; 8]; 8] {
    let t = dct_matrix();
    let mut tmp = [[0f32; 8]; 8];
    for m in 0..8 {
        for x in 0..8 {
            let mut s = 0.0;
            for n in 0..8 {
                s += c[m][n] * t[n][x];
            }
            tmp[m][x] = s;
        }
    }
    let mut out = [[0f32; 8]; 8];
    for y in 0..8 {
        for x in 0..8 {
            let mut s = 0.0;
            for m in 0..8 {
                s += tmp[m][x] * t[m][y];
            }
            out[y][x] = s;
        }
    }
    out
}

/// Per-slot QIM step for a profile.
pub fn slot_deltas(delta_base: f32) -> [f32; SLOTS_PER_BLOCK] {
    let mut d = [0f32; SLOTS_PER_BLOCK];
    for (i, &q) in SLOT_Q.iter().enumerate() {
        d[i] = delta_base * ((q as f32 / Q_REF).max(0.75));
    }
    d
}

pub fn qim_embed(c: f32, bit: bool, dither: f32, delta: f32) -> f32 {
    let anchor = dither + if bit { delta * 0.5 } else { 0.0 };
    anchor + delta * ((c - anchor) / delta).round()
}

pub fn qim_decode(c: f32, dither: f32, delta: f32) -> SoftChip {
    let u = c - dither;
    let q = u - delta * (u / delta).floor();
    let lo = delta * 0.25;
    let hi = delta * 0.75;
    let bit = q >= lo && q < hi;
    let conf = (q - lo).abs().min((q - hi).abs()) / lo;
    SoftChip { bit, conf: conf.clamp(0.0, 1.0) }
}

fn is_jpeg(bytes: &[u8]) -> bool {
    bytes.len() > 4 && bytes[0] == 0xFF && bytes[1] == 0xD8
}

/// Decode any supported image (JPEG natively to YCbCr; PNG, WebP, ... via RGB).
pub fn decode_source(bytes: &[u8]) -> Result<Carrier> {
    if is_jpeg(bytes) {
        return decode_jpeg_raw(bytes);
    }
    let img = image::load_from_memory(bytes).map_err(|_| Error::new(ErrorKind::MalformedImage, "not a decodable image (JPEG, PNG or WebP)"))?;
    let rgb = img.to_rgb8();
    let (w, h) = (rgb.width() as usize, rgb.height() as usize);
    check_dims(w, h)?;
    let mut y = Vec::with_capacity(w * h);
    let mut cb = Vec::with_capacity(w * h);
    let mut cr = Vec::with_capacity(w * h);
    for p in rgb.pixels() {
        let (r, g, b) = (p.0[0] as f32, p.0[1] as f32, p.0[2] as f32);
        y.push(0.299 * r + 0.587 * g + 0.114 * b);
        cb.push(128.0 - 0.168736 * r - 0.331264 * g + 0.5 * b);
        cr.push(128.0 + 0.5 * r - 0.418688 * g - 0.081312 * b);
    }
    Ok(mk_carrier(w, h, y, cb, cr))
}

fn check_dims(w: usize, h: usize) -> Result<()> {
    if w == 0 || h == 0 || w > MAX_DIM as usize || h > MAX_DIM as usize {
        return Err(Error::new(ErrorKind::MalformedImage, "unsupported dimensions"));
    }
    Ok(())
}

fn mk_carrier(w: usize, h: usize, y: Vec<f32>, cb: Vec<f32>, cr: Vec<f32>) -> Carrier {
    Carrier { w, h, bw: w / 8, bh: h / 8, y, cb, cr }
}

/// Decode a JPEG natively to YCbCr (the luma plane is exactly the one the
/// encoder wrote). Grayscale gives neutral chroma; CMYK/YCCK is converted to RGB.
fn decode_jpeg_raw(bytes: &[u8]) -> Result<Carrier> {
    let mut dec = JpegDecoder::new(bytes);
    dec.decode_headers().map_err(|_| Error::new(ErrorKind::MalformedImage, "not a decodable JPEG"))?;
    let info = dec.info().ok_or_else(|| Error::new(ErrorKind::MalformedImage, "missing image info"))?;
    let (w, h, components) = (info.width as usize, info.height as usize, info.components);
    check_dims(w, h)?;
    let cs = match components {
        1 => ColorSpace::Luma,
        3 => ColorSpace::YCbCr,
        _ => ColorSpace::RGB,
    };
    dec.set_options(DecoderOptions::default().jpeg_set_out_colorspace(cs));
    let data = dec.decode().map_err(|_| Error::new(ErrorKind::MalformedImage, "not a decodable JPEG"))?;
    let pp = data.len() / (w * h).max(1);
    let mut y = vec![0f32; w * h];
    let mut cb = vec![128f32; w * h];
    let mut cr = vec![128f32; w * h];
    match (components, pp) {
        (1, 1) => {
            for i in 0..w * h {
                y[i] = data[i] as f32;
            }
        }
        (3, 3) => {
            for i in 0..w * h {
                y[i] = data[3 * i] as f32;
                cb[i] = data[3 * i + 1] as f32;
                cr[i] = data[3 * i + 2] as f32;
            }
        }
        (_, 3) | (_, 4) => {
            for i in 0..w * h {
                let (r, g, b) = (data[pp * i] as f32, data[pp * i + 1] as f32, data[pp * i + 2] as f32);
                y[i] = 0.299 * r + 0.587 * g + 0.114 * b;
                cb[i] = 128.0 - 0.168736 * r - 0.331264 * g + 0.5 * b;
                cr[i] = 128.0 + 0.5 * r - 0.418688 * g - 0.081312 * b;
            }
        }
        _ => return Err(Error::new(ErrorKind::MalformedImage, "unsupported pixel format")),
    }
    Ok(mk_carrier(w, h, y, cb, cr))
}

/// Encode the carrier as a baseline JPEG without an RGB round trip.
pub fn encode_jpeg(car: &Carrier, quality: u8) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut enc = Encoder::new(&mut out, quality);
    enc.set_sampling_factor(jpeg_encoder::SamplingFactor::F_1_1);
    let mut ycc = Vec::with_capacity(car.w * car.h * 3);
    for i in 0..car.y.len() {
        ycc.push(car.y[i].clamp(0.0, 255.0).round() as u8);
        ycc.push(car.cb[i].clamp(0.0, 255.0).round() as u8);
        ycc.push(car.cr[i].clamp(0.0, 255.0).round() as u8);
    }
    enc.encode(&ycc, car.w as u16, car.h as u16, ColorType::Ycbcr)
        .map_err(|e| Error::new(ErrorKind::Internal, e.to_string()))?;
    Ok(out)
}

/// Recompress an embedded image with the JPEG encoder at `quality` (for tests).
pub fn recompress(bytes: &[u8], quality: u8) -> Result<Vec<u8>> {
    let car = decode_source(bytes)?;
    encode_jpeg(&car, quality)
}

/// Luma as an RGB-path consumer (any viewer, any transcoding platform) would
/// reconstruct it: colour conversion with clamping, then BT.601 luma.
pub fn y_rgb(car: &Carrier) -> Vec<f32> {
    let mut out = Vec::with_capacity(car.y.len());
    for i in 0..car.y.len() {
        let (y, cb, cr) = (car.y[i], car.cb[i] - 128.0, car.cr[i] - 128.0);
        let r = (y + 1.402 * cr).clamp(0.0, 255.0);
        let g = (y - 0.344136 * cb - 0.714136 * cr).clamp(0.0, 255.0);
        let b = (y + 1.772 * cb).clamp(0.0, 255.0);
        out.push(0.299 * r + 0.587 * g + 0.114 * b);
    }
    out
}

/// Largest chroma scale in [0, 1] that keeps the block's pixels inside the RGB
/// gamut for every luma value in `[lo, hi]`.
fn chroma_fit(lo: f32, hi: f32, cb: f32, cr: f32) -> f32 {
    let (cb, cr) = (cb - 128.0, cr - 128.0);
    let mut a = 1.0f32;
    let mut limit = |need: f32, gain: f32| {
        if gain.abs() > 1e-6 {
            let v = need / gain.abs();
            if v < a {
                a = v.max(0.0);
            }
        }
    };
    // R = Y + 1.402 cr
    if cr > 0.0 {
        limit(255.0 - hi, 1.402 * cr);
    } else {
        limit(lo, 1.402 * cr);
    }
    // B = Y + 1.772 cb
    if cb > 0.0 {
        limit(255.0 - hi, 1.772 * cb);
    } else {
        limit(lo, 1.772 * cb);
    }
    // G = Y - 0.344 cb - 0.714 cr
    let g = -0.344136 * cb - 0.714136 * cr;
    if g > 0.0 {
        limit(255.0 - hi, g);
    } else {
        limit(lo, g);
    }
    a
}

impl Carrier {
    pub fn blocks(&self) -> usize {
        self.bw * self.bh
    }

    pub fn total_positions(&self) -> usize {
        self.blocks() * SLOTS_PER_BLOCK
    }

    /// Every bootstrap placement: one copy of the 2040 public chips per tile.
    /// Entries are (block, slot, chip index).
    pub fn bootstrap_positions(&self) -> Vec<(usize, u8, usize)> {
        let mut v = Vec::new();
        for i in 0..BOOTSTRAP_CHIPS {
            let (tx, ty, s) = bootstrap_chip(i);
            for a in 0..=(self.bw / TILE_BLOCKS) {
                for b in 0..=(self.bh / TILE_BLOCKS) {
                    let (bx, by) = (tx + a * TILE_BLOCKS, ty + b * TILE_BLOCKS);
                    if bx < self.bw && by < self.bh {
                        v.push((by * self.bw + bx, s as u8, i));
                    }
                }
            }
        }
        v
    }

    /// Mask of positions occupied by any bootstrap or pilot copy.
    pub fn bootstrap_mask(&self) -> Vec<bool> {
        bootstrap_mask(self.bw, self.bh)
    }

    /// Shuffled payload positions excluding bootstrap positions; exactly `count` entries.
    pub fn payload_positions(&self, key: &[u8; 32], count: usize) -> Vec<(usize, u8)> {
        let total = self.total_positions();
        let boot = self.bootstrap_mask();
        let perm = seeded_permutation(key, total);
        let mut v = Vec::with_capacity(count.min(total));
        for p in perm {
            if !boot[p as usize] && v.len() < count {
                let p = p as usize;
                v.push((p / SLOTS_PER_BLOCK, (p % SLOTS_PER_BLOCK) as u8));
            }
        }
        v
    }

    fn block_pixels(y: &[f32], w: usize, b: usize, bw: usize) -> [[f32; 8]; 8] {
        let bx = (b % bw) * 8;
        let by = (b / bw) * 8;
        let mut p = [[0f32; 8]; 8];
        for yy in 0..8 {
            let row = (by + yy) * w + bx;
            for xx in 0..8 {
                p[yy][xx] = y[row + xx] - 128.0;
            }
        }
        p
    }

    /// Write chips into the carrier. `per_block[b]` lists (slot, bit, dither) for
    /// block `b`. The pattern is embedded into the RGB-path luma, blocks near
    /// black/white get DC headroom, and chroma is desaturated where needed so the
    /// pattern stays inside the RGB gamut.
    pub fn embed_chips(&mut self, per_block: &[Vec<(u8, bool, f32)>], deltas: &[f32; SLOTS_PER_BLOCK], chroma_scale: f32) {
        let (w, bw) = (self.w, self.bw);
        let y_rgb = y_rgb(self);
        for (b, list) in per_block.iter().enumerate() {
            if list.is_empty() {
                continue;
            }
            let c0 = fdct(&Self::block_pixels(&y_rgb, w, b, bw));
            // Fit the pattern into [CLIP_MARGIN, 255-CLIP_MARGIN]: shrink the
            // block's own AC content until pattern and content fit together,
            // then move the DC term so nothing touches the rails.
            let mut contrast = 1.0f32;
            let (mut p, mut lo, mut hi) = loop {
                let mut c = c0;
                for row in c.iter_mut().skip(1) {
                    for v in row.iter_mut() {
                        *v *= contrast;
                    }
                }
                for v in c[0].iter_mut().skip(1) {
                    *v *= contrast;
                }
                for &(s, bit, d) in list {
                    let (u, v) = SLOTS[s as usize];
                    c[u][v] = qim_embed(c[u][v], bit, d, deltas[s as usize]);
                }
                let p = idct(&c);
                let mut lo = f32::MAX;
                let mut hi = f32::MIN;
                for row in &p {
                    for &v in row {
                        lo = lo.min(v);
                        hi = hi.max(v);
                    }
                }
                if contrast <= 0.3 || (lo + 128.0 >= CLIP_MARGIN && hi + 128.0 <= 255.0 - CLIP_MARGIN) {
                    break (p, lo, hi);
                }
                contrast *= 0.85;
            };
            let shift = if hi + 128.0 > 255.0 - CLIP_MARGIN {
                255.0 - CLIP_MARGIN - hi - 128.0
            } else if lo + 128.0 < CLIP_MARGIN {
                CLIP_MARGIN - lo - 128.0
            } else {
                0.0
            };
            if shift != 0.0 {
                for row in &mut p {
                    for v in row.iter_mut() {
                        *v += shift;
                    }
                }
                lo += shift;
                hi += shift;
            }
            let bx = (b % bw) * 8;
            let by = (b / bw) * 8;
            for yy in 0..8 {
                let row = (by + yy) * w + bx;
                for xx in 0..8 {
                    let i = row + xx;
                    self.y[i] = (p[yy][xx] + 128.0).round();
                }
            }
            // Chroma: keep every pixel of the block in gamut for the whole luma range.
            let (lo, hi) = (lo + 128.0, hi + 128.0);
            let mut a = 1.0f32;
            for yy in 0..8 {
                let row = (by + yy) * w + bx;
                for xx in 0..8 {
                    let i = row + xx;
                    a = a.min(chroma_fit(lo, hi, self.cb[i], self.cr[i]));
                }
            }
            a *= chroma_scale;
            for yy in 0..8 {
                let row = (by + yy) * w + bx;
                for xx in 0..8 {
                    let i = row + xx;
                    self.cb[i] = 128.0 + (self.cb[i] - 128.0) * a;
                    self.cr[i] = 128.0 + (self.cr[i] - 128.0) * a;
                }
            }
        }
    }
}

/// Slots whose bootstrap lattice fit is below this are treated as erased.
pub const SLOT_MIN_FIT: f32 = 0.58;

/// Chips of the known bootstrap header bytes: magic, version, slot count.
pub const KNOWN_CHIPS: usize = 6 * 8;
pub const KNOWN_BYTES: [u8; 6] = [b'C', b'W', b'L', b'P', 2, 10];

/// DCT coefficients of every block of a luma plane at the canonical grid.
#[derive(Clone)]
pub struct Grid {
    pub bw: usize,
    pub bh: usize,
    /// `coeffs[b][s]` is the coefficient of slot `s` in block `b`.
    pub coeffs: Vec<[f32; SLOTS_PER_BLOCK]>,
    /// Blocks that lie inside the received image (false after a crop).
    pub present: Vec<bool>,
}

impl Grid {
    pub fn from_luma(y: &[f32], w: usize, bw: usize, bh: usize) -> Grid {
        let mut coeffs = vec![[0f32; SLOTS_PER_BLOCK]; bw * bh];
        for b in 0..bw * bh {
            let c = fdct(&Carrier::block_pixels(y, w, b, bw));
            for (k, &(u, v)) in SLOTS.iter().enumerate() {
                coeffs[b][k] = c[u][v];
            }
        }
        Grid { bw, bh, coeffs, present: vec![true; bw * bh] }
    }

    /// Grid over a plane of exactly `bw*8 x bh*8` pixels with a presence mask.
    pub fn with_present(y: &[f32], bw: usize, bh: usize, present: Vec<bool>) -> Grid {
        let mut g = Grid::from_luma(y, bw * 8, bw, bh);
        g.present = present;
        g
    }

    fn read(&self, b: usize, s: usize, dither: f32, delta: f32, gain: f32) -> Option<SoftChip> {
        if b >= self.coeffs.len() || !self.present[b] {
            return None;
        }
        Some(qim_decode(self.coeffs[b][s] / gain, dither, delta))
    }

    /// Bootstrap chips `range` at tile offset `(ox, oy)` without gain
    /// compensation (used by the geometric scan).
    fn raw_chips(&self, ox: usize, oy: usize, deltas: &[f32; SLOTS_PER_BLOCK], range: std::ops::Range<usize>) -> Vec<Option<SoftChip>> {
        self.chips_with_gain(ox, oy, deltas, &[1.0; SLOTS_PER_BLOCK], range)
    }

    /// Bootstrap chips `range` at tile offset `(ox, oy)`, decoding slot `s` with
    /// its estimated gain `gains[s]`. Chips whose every copy is absent are `None`.
    fn chips_with_gain(&self, ox: usize, oy: usize, deltas: &[f32; SLOTS_PER_BLOCK], gains: &[f32; SLOTS_PER_BLOCK], range: std::ops::Range<usize>) -> Vec<Option<SoftChip>> {
        self.chips_strided(ox, oy, deltas, gains, range, 1)
    }

    /// Like `chips_with_gain`, evaluating only every `step`-th chip of `range`.
    fn chips_strided(&self, ox: usize, oy: usize, deltas: &[f32; SLOTS_PER_BLOCK], gains: &[f32; SLOTS_PER_BLOCK], range: std::ops::Range<usize>, step: usize) -> Vec<Option<SoftChip>> {
        range
            .step_by(step)
            .map(|i| {
                let (tx, ty, s) = bootstrap_chip(i);
                let d = bootstrap_dither(i, deltas[s]);
                let mut sum = 0f32;
                let mut n = 0;
                for a in 0..=(self.bw / TILE_BLOCKS) + 1 {
                    for b in 0..=(self.bh / TILE_BLOCKS) + 1 {
                        let bx = tx as isize + ox as isize + a as isize * TILE_BLOCKS as isize - TILE_BLOCKS as isize;
                        let by = ty as isize + oy as isize + b as isize * TILE_BLOCKS as isize - TILE_BLOCKS as isize;
                        if bx < 0 || by < 0 || bx >= self.bw as isize || by >= self.bh as isize {
                            continue;
                        }
                        if let Some(c) = self.read(by as usize * self.bw + bx as usize, s, d, deltas[s], gains[s]) {
                            sum += if c.bit { c.conf } else { -c.conf };
                            n += 1;
                        }
                    }
                }
                if n == 0 {
                    None
                } else {
                    Some(SoftChip { bit: sum > 0.0, conf: (sum.abs() / n as f32).min(1.0) })
                }
            })
            .collect()
    }

    /// Mean lattice confidence of all present bootstrap chips at tile offset
    /// `(ox, oy)` with unity gain: ~0.5 for a wrong offset, well above for the
    /// right one. A cheap second-stage filter after the header-chip scan.
    pub fn unity_fit(&self, ox: usize, oy: usize, deltas: &[f32; SLOTS_PER_BLOCK]) -> f32 {
        // A few coarse gains keep the stage tolerant to sharpening (~1.5x) and
        // attenuation (~0.7x) before the precise per-slot estimate runs.
        [1.0f32, 0.7, 1.4, 2.0].iter().map(|&g| self.fit_at_gain(ox, oy, deltas, g)).fold(0.0f32, f32::max)
    }

    /// Cheap gain-tolerant fit on a strided subset of the low-frequency chips,
    /// for scanning every tile offset.
    pub fn quick_fit(&self, ox: usize, oy: usize, deltas: &[f32; SLOTS_PER_BLOCK]) -> f32 {
        let mut best = 0f32;
        for &gain in &[1.0f32, 0.7, 1.5] {
            let step = 6;
            let chips = self.chips_strided(ox, oy, deltas, &[gain; SLOTS_PER_BLOCK], 0..BOOTSTRAP_CHIPS, step);
            let mut sum = 0f32;
            let mut n = 0;
            for (k, c) in chips.iter().enumerate() {
                if [2usize, 3, 8, 9].contains(&bootstrap_chip(k * step).2) {
                    continue;
                }
                if let Some(c) = c {
                    sum += c.conf;
                    n += 1;
                }
            }
            if n > 0 {
                best = best.max(sum / n as f32);
            }
        }
        best
    }

    fn fit_at_gain(&self, ox: usize, oy: usize, deltas: &[f32; SLOTS_PER_BLOCK], gain: f32) -> f32 {
        // Only the six lowest-frequency slots: they survive a 1-px misalignment
        // (0.7) where the k=3 slots do not, so the fit stays discriminative.
        let chips = self.chips_with_gain(ox, oy, deltas, &[gain; SLOTS_PER_BLOCK], 0..BOOTSTRAP_CHIPS);
        let mut sum = 0f32;
        let mut n = 0;
        for (i, c) in chips.iter().enumerate() {
            if [2usize, 3, 8, 9].contains(&bootstrap_chip(i).2) {
                continue;
            }
            if let Some(c) = c {
                sum += c.conf;
                n += 1;
            }
        }
        if n == 0 {
            0.0
        } else {
            sum / n as f32
        }
    }

    /// Gain-aware mean lattice fit over all slots (see `estimate_slots`):
    /// ~0.5 for a wrong offset regardless of attenuation, well above for the
    /// right one. Used to rank offset candidates.
    pub fn pilot_fit(&self, ox: usize, oy: usize, deltas: &[f32; SLOTS_PER_BLOCK]) -> f32 {
        let (_, fit) = self.estimate_slots(ox, oy, deltas);
        let mut sum = 0f32;
        let mut n = 0;
        for &f in fit.iter() {
            if f > 0.0 {
                sum += f;
                n += 1;
            }
        }
        if n == 0 {
            0.0
        } else {
            sum / n as f32
        }
    }

    /// Per-slot gain and lattice fit estimated from the bootstrap chips at tile
    /// offset `(ox, oy)`. The bootstrap's lattice is a public pilot: the gain
    /// that lands its chips most exactly on the lattice is the attenuation the
    /// image suffered in that slot (blur, resizing, contrast change).
    pub fn estimate_slots(&self, ox: usize, oy: usize, deltas: &[f32; SLOTS_PER_BLOCK]) -> ([f32; SLOTS_PER_BLOCK], [f32; SLOTS_PER_BLOCK]) {
        let mut gains = [1f32; SLOTS_PER_BLOCK];
        let mut fit = [0f32; SLOTS_PER_BLOCK];
        for s in 0..SLOTS_PER_BLOCK {
            // Collect the raw coefficients of this slot's bootstrap chips.
            let mut vals: Vec<(f32, f32)> = Vec::new();
            for i in (s * 8..BOOTSTRAP_CHIPS).step_by(SLOTS_PER_BLOCK * 8) {
                let (tx, ty, cs) = bootstrap_chip(i);
                if cs != s {
                    continue;
                }
                let d = bootstrap_dither(i, deltas[s]);
                for a in 0..=(self.bw / TILE_BLOCKS) + 1 {
                    for b in 0..=(self.bh / TILE_BLOCKS) + 1 {
                        let bx = tx as isize + ox as isize + a as isize * TILE_BLOCKS as isize - TILE_BLOCKS as isize;
                        let by = ty as isize + oy as isize + b as isize * TILE_BLOCKS as isize - TILE_BLOCKS as isize;
                        if bx < 0 || by < 0 || bx >= self.bw as isize || by >= self.bh as isize || !self.present[by as usize * self.bw + bx as usize] {
                            continue;
                        }
                        vals.push((self.coeffs[by as usize * self.bw + bx as usize][s], d));
                    }
                }
            }
            if vals.len() < 16 {
                fit[s] = 0.0;
                continue;
            }
            let mean_fit = |g: f32| vals.iter().map(|&(c, d)| qim_decode(c / g, d, deltas[s]).conf).sum::<f32>() / vals.len() as f32;
            let fit1 = mean_fit(1.0);
            // Stay at unity gain unless the lattice clearly fits better elsewhere:
            // a spurious gain would corrupt a slot that was fine.
            let mut best = (fit1, 1f32);
            if fit1 < SLOT_MIN_FIT {
                for k in 0..=220 {
                    let g = 0.3 + k as f32 * 0.01;
                    let mean = mean_fit(g);
                    if mean > best.0 {
                        best = (mean, g);
                    }
                }
                if best.0 < fit1 + 0.08 {
                    best = (fit1, 1.0);
                }
            }
            fit[s] = best.0;
            gains[s] = best.1;
        }
        (gains, fit)
    }


    /// Bootstrap chips read at tile-relative block offset `(ox, oy)`: chip `i` is
    /// taken from every tile copy that is present and soft-combined.
    pub fn bootstrap_chips(&self, ox: usize, oy: usize, deltas: &[f32; SLOTS_PER_BLOCK]) -> Vec<Option<SoftChip>> {
        self.raw_chips(ox, oy, deltas, 0..BOOTSTRAP_CHIPS)
    }

    /// Bootstrap chips with per-slot gain compensation; chips in slots whose
    /// lattice fit is below `min_fit` are erased.
    pub fn bootstrap_chips_compensated(&self, ox: usize, oy: usize, deltas: &[f32; SLOTS_PER_BLOCK], gains: &[f32; SLOTS_PER_BLOCK], min_fit: f32, fit: &[f32; SLOTS_PER_BLOCK]) -> Vec<Option<SoftChip>> {
        let mut chips = self.chips_with_gain(ox, oy, deltas, gains, 0..BOOTSTRAP_CHIPS);
        for (i, c) in chips.iter_mut().enumerate() {
            if fit[bootstrap_chip(i).2] < min_fit {
                *c = None;
            }
        }
        chips
    }

    /// Known header chips (magic, version, flags) for the geometric pre-filter.
    pub fn known_chips(&self, ox: usize, oy: usize, deltas: &[f32; SLOTS_PER_BLOCK]) -> Vec<Option<SoftChip>> {
        self.raw_chips(ox, oy, deltas, 0..KNOWN_CHIPS)
    }

    /// Payload chips for a canonical grid of `canon` blocks, read at the absolute
    /// block offset `(dx, dy)`. Positions follow the seeded permutation of the
    /// canonical grid minus every bootstrap copy; chips outside the received
    /// image are `None`.
    pub fn payload_chips(&self, key: &[u8; 32], count: usize, deltas: &[f32; SLOTS_PER_BLOCK], canon: (usize, usize), dx: isize, dy: isize, gains: &[f32; SLOTS_PER_BLOCK], reliable: &[bool; SLOTS_PER_BLOCK]) -> Vec<Option<SoftChip>> {
        let (cbw, cbh) = canon;
        let total = cbw * cbh * SLOTS_PER_BLOCK;
        let boot = bootstrap_mask(cbw, cbh);
        let perm = seeded_permutation(key, total);
        let mut out = Vec::with_capacity(count);
        for &p in perm.iter() {
            if out.len() == count {
                break;
            }
            let p = p as usize;
            if boot[p] {
                continue;
            }
            let (b, s) = (p / SLOTS_PER_BLOCK, p % SLOTS_PER_BLOCK);
            let (bx, by) = (b % cbw, b / cbw);
            let d = payload_dither(key, out.len(), deltas[s]);
            let chip = if reliable[s] {
                shifted_block(self.bw, self.bh, bx, by, dx, dy).and_then(|b| self.read(b, s, d, deltas[s], gains[s]))
            } else {
                None
            };
            out.push(chip);
        }
        out
    }
}

fn shifted_block(bw: usize, bh: usize, bx: usize, by: usize, dx: isize, dy: isize) -> Option<usize> {
    let nx = bx as isize + dx;
    let ny = by as isize + dy;
    if nx < 0 || ny < 0 || nx >= bw as isize || ny >= bh as isize {
        return None;
    }
    Some(ny as usize * bw + nx as usize)
}

/// Mask of the positions used by the tiled bootstrap on a `bw x bh` grid.
pub fn bootstrap_mask(bw: usize, bh: usize) -> Vec<bool> {
    let mut boot = vec![false; bw * bh * SLOTS_PER_BLOCK];
    let mut mark = |tx: usize, ty: usize, s: usize| {
        for a in 0..=(bw / TILE_BLOCKS) {
            for b in 0..=(bh / TILE_BLOCKS) {
                let (bx, by) = (tx + a * TILE_BLOCKS, ty + b * TILE_BLOCKS);
                if bx < bw && by < bh {
                    boot[(by * bw + bx) * SLOTS_PER_BLOCK + s] = true;
                }
            }
        }
    };
    for i in 0..BOOTSTRAP_CHIPS {
        let (tx, ty, s) = bootstrap_chip(i);
        mark(tx, ty, s);
    }
    boot
}

/// Dihedral orientation applied to a received image before reading.
/// 0 identity, 1 rotate 90° clockwise, 2 rotate 180°, 3 rotate 270°,
/// 4 flip horizontal, 5 flip vertical, 6 transpose, 7 anti-transpose.
pub fn orient(y: &[f32], w: usize, h: usize, o: u8) -> (Vec<f32>, usize, usize) {
    let (ow, oh) = if (o & 1 == 1 && o < 4) || o >= 6 { (h, w) } else { (w, h) };
    let mut out = vec![0f32; ow * oh];
    for oy in 0..oh {
        for ox in 0..ow {
            let (x, y_) = match o {
                1 => (oy, h - 1 - ox),
                2 => (w - 1 - ox, h - 1 - oy),
                3 => (w - 1 - oy, ox),
                4 => (w - 1 - ox, oy),
                5 => (ox, h - 1 - oy),
                6 => (oy, ox),
                7 => (h - 1 - oy, w - 1 - ox),
                _ => (ox, oy),
            };
            out[oy * ow + ox] = y[y_ * w + x];
        }
    }
    (out, ow, oh)
}

fn catmull_rom(t: f32) -> [f32; 4] {
    let t2 = t * t;
    let t3 = t2 * t;
    [-0.5 * t3 + t2 - 0.5 * t, 1.5 * t3 - 2.5 * t2 + 1.0, -1.5 * t3 + 2.0 * t2 + 0.5 * t, 0.5 * t3 - 0.5 * t2]
}

/// Box-downsample by an integer factor when the received image is much larger
/// than the canonical grid (limits aliasing before the bicubic pass).
fn box_downsample(y: &[f32], w: usize, h: usize, k: usize) -> (Vec<f32>, usize, usize) {
    let (nw, nh) = (w / k, h / k);
    let mut out = vec![0f32; nw * nh];
    for ny in 0..nh {
        for nx in 0..nw {
            let mut acc = 0f32;
            for j in 0..k {
                for i in 0..k {
                    acc += y[(ny * k + j) * w + nx * k + i];
                }
            }
            out[ny * nw + nx] = acc / (k * k) as f32;
        }
    }
    (out, nw, nh)
}

/// Reconstruct the canonical luma plane of a `bw_c x bh_c` block grid from a
/// received plane whose scale is `sx, sy` (received pixels per canonical pixel).
/// Canonical pixel `c` samples received `(c + 0.5) * s - 0.5 + phase`.
/// Returns the plane and a per-block presence mask (blocks whose pixels all
/// lie inside the received image).
pub fn resample(y: &[f32], w: usize, h: usize, bw_c: usize, bh_c: usize, sx: f32, sy: f32, phase: (f32, f32)) -> (Vec<f32>, Vec<bool>) {
    let (mut sx, mut sy) = (sx, sy);
    let k = sx.min(sy);
    let owned: Option<Vec<f32>> = if k > 1.5 { Some(box_downsample(y, w, h, k.round() as usize).0) } else { None };
    let (y, w, h) = match &owned {
        Some(v) => {
            let f = k.round() as usize;
            sx /= f as f32;
            sy /= f as f32;
            (v.as_slice(), w / f, h / f)
        }
        None => (y, w, h),
    };
    let (cw, ch) = (bw_c * 8, bh_c * 8);
    let mut out = vec![0f32; cw * ch];
    let mut xbase = vec![0usize; cw];
    let mut xw = vec![[0f32; 4]; cw];
    for cx in 0..cw {
        let rx = (cx as f32 + 0.5) * sx - 0.5 + phase.0;
        let b = rx.floor();
        let t = rx - b;
        xbase[cx] = b as isize as usize;
        xw[cx] = catmull_rom(t);
    }
    let mut present = vec![false; bw_c * bh_c];
    for cy in 0..ch {
        let ry = (cy as f32 + 0.5) * sy - 0.5 + phase.1;
        let by = ry.floor();
        let ty = ry - by;
        let wy = catmull_rom(ty);
        let byi = by as isize;
        for cx in 0..cw {
            let mut acc = 0f32;
            for (j, &wyj) in wy.iter().enumerate() {
                let syi = byi + j as isize - 1;
                if syi < 0 || syi >= h as isize {
                    continue;
                }
                let row = &y[syi as usize * w..];
                let xb = xbase[cx] as isize;
                let mut line = 0f32;
                for (i, &wxi) in xw[cx].iter().enumerate() {
                    let sxi = xb + i as isize - 1;
                    if sxi < 0 || sxi >= w as isize {
                        continue;
                    }
                    line += wxi * row[sxi as usize];
                }
                acc += wyj * line;
            }
            out[cy * cw + cx] = acc;
        }
    }
    for byy in 0..bh_c {
        for bxx in 0..bw_c {
            let (x0, x1) = (bxx * 8, bxx * 8 + 7);
            let (y0, y1) = (byy * 8, byy * 8 + 7);
            let rx0 = (x0 as f32 + 0.5) * sx - 0.5 + phase.0;
            let rx1 = (x1 as f32 + 0.5) * sx - 0.5 + phase.0;
            let ry0 = (y0 as f32 + 0.5) * sy - 0.5 + phase.1;
            let ry1 = (y1 as f32 + 0.5) * sy - 0.5 + phase.1;
            present[byy * bw_c + bxx] = rx0 >= 0.0 && ry0 >= 0.0 && rx1 <= (w - 1) as f32 && ry1 <= (h - 1) as f32;
        }
    }
    (out, present)
}

/// Resample the 64 pixels of one canonical block from a received plane.
pub fn sample_block(y: &[f32], w: usize, h: usize, sx: f32, sy: f32, phase: (f32, f32), bx: usize, by: usize) -> [[f32; 8]; 8] {
    let mut p = [[0f32; 8]; 8];
    let mut xw = [[0f32; 4]; 8];
    let mut xb = [0isize; 8];
    for i in 0..8 {
        let rx = ((bx * 8 + i) as f32 + 0.5) * sx - 0.5 + phase.0;
        let b = rx.floor();
        xb[i] = b as isize;
        xw[i] = catmull_rom(rx - b);
    }
    for j in 0..8 {
        let ry = ((by * 8 + j) as f32 + 0.5) * sy - 0.5 + phase.1;
        let b = ry.floor();
        let yw = catmull_rom(ry - b);
        let yb = b as isize;
        for i in 0..8 {
            let mut acc = 0f32;
            for (jj, &wyj) in yw.iter().enumerate() {
                let syi = yb + jj as isize - 1;
                if syi < 0 || syi >= h as isize {
                    continue;
                }
                let row = &y[syi as usize * w..];
                let mut line = 0f32;
                for (ii, &wxi) in xw[i].iter().enumerate() {
                    let sxi = xb[i] + ii as isize - 1;
                    if sxi < 0 || sxi >= w as isize {
                        continue;
                    }
                    line += wxi * row[sxi as usize];
                }
                acc += wyj * line;
            }
            p[j][i] = acc;
        }
    }
    p
}

/// Signed soft value of a chip: positive means bit 1, magnitude is confidence.
pub fn qim_signed(c: f32, dither: f32, delta: f32) -> f32 {
    let s = qim_decode(c, dither, delta);
    if s.bit {
        s.conf
    } else {
        -s.conf
    }
}

/// Score of the known header chips for a candidate geometry, reading only the
/// blocks that hold them (cheap enough to sweep over canonical sizes).
pub fn known_score(y: &[f32], w: usize, h: usize, bw_c: usize, bh_c: usize, sx: f32, sy: f32, phase: (f32, f32), shift: (isize, isize), deltas: &[f32; SLOTS_PER_BLOCK]) -> u32 {
    let mut score = 0;
    let mut seen = 0;
    for i in 0..KNOWN_CHIPS {
        let (tx, ty, s) = bootstrap_chip(i);
        let want = KNOWN_BYTES[i / 8] & (1 << (7 - i % 8)) != 0;
        let d = bootstrap_dither(i, deltas[s]);
        let (u, v) = SLOTS[s];
        let mut sum = 0f32;
        let mut n = 0;
        for a in 0..=(bw_c / TILE_BLOCKS) {
            for b in 0..=(bh_c / TILE_BLOCKS) {
                let bx = tx as isize + shift.0 + a as isize * TILE_BLOCKS as isize;
                let by = ty as isize + shift.1 + b as isize * TILE_BLOCKS as isize;
                if bx < 0 || by < 0 || bx as usize >= bw_c || by as usize >= bh_c {
                    continue;
                }
                let (bx, by) = (bx as usize, by as usize);
                let rx0 = (bx * 8) as f32 * sx;
                let ry0 = (by * 8) as f32 * sy;
                if rx0 < -1.0 || ry0 < -1.0 || rx0 + 8.0 * sx > w as f32 + 1.0 || ry0 + 8.0 * sy > h as f32 + 1.0 {
                    continue;
                }
                let c = fdct(&sample_block(y, w, h, sx, sy, phase, bx, by));
                sum += qim_signed(c[u][v], d, deltas[s]);
                n += 1;
            }
        }
        if n > 0 {
            seen += 1;
            if (sum > 0.0) == want {
                score += 1;
            }
        }
    }
    if seen < KNOWN_CHIPS * 3 / 4 {
        0
    } else {
        score
    }
}

pub fn make_seed() -> [u8; 28] {
    use rand::RngCore;
    let mut s = [0u8; 28];
    rand::thread_rng().fill_bytes(&mut s);
    s
}

pub fn psnr(a: &[f32], b: &[f32]) -> f32 {
    let mut se = 0f64;
    for (x, y) in a.iter().zip(b) {
        let d = (*x - *y) as f64;
        se += d * d;
    }
    let mse = se / a.len() as f64;
    if mse == 0.0 {
        f32::INFINITY
    } else {
        (10.0 * (255.0f64 * 255.0 / mse).log10()) as f32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chroma_fit_keeps_gamut() {
        // A saturated blue sky pixel: luma 170, needs most of the chroma removed
        // once the pattern swings the luma by +-16.
        let a = chroma_fit(154.0, 186.0, 176.0, 92.0);
        assert!(a < 1.0 && a > 0.0, "{a}");
        for y in [154.0, 186.0] {
            let cb = 128.0 + (176.0 - 128.0) * a;
            let cr = 128.0 + (92.0 - 128.0) * a;
            let r = y + 1.402 * (cr - 128.0);
            let g = y - 0.344136 * (cb - 128.0) - 0.714136 * (cr - 128.0);
            let b = y + 1.772 * (cb - 128.0);
            assert!(r >= -0.01 && r <= 255.01 && g >= -0.01 && g <= 255.01 && b >= -0.01 && b <= 255.01, "{y}: {r} {g} {b}");
        }
        // A neutral pixel never needs desaturation.
        assert_eq!(chroma_fit(20.0, 230.0, 128.0, 128.0), 1.0);
    }

    #[test]
    fn dct_roundtrip() {
        let mut p = [[0f32; 8]; 8];
        for y in 0..8 {
            for x in 0..8 {
                p[y][x] = ((x * 7 + y * 13) % 31) as f32 - 15.0;
            }
        }
        let c = fdct(&p);
        let back = idct(&c);
        for y in 0..8 {
            for x in 0..8 {
                assert!((back[y][x] - p[y][x]).abs() < 1e-3);
            }
        }
    }
}
