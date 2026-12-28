//! JPEG signal codec: quantization-index modulation (QIM) on twelve low/mid-frequency
//! luminance DCT coefficients per 8x8 block, keyed dither, soft decisions.
//!
//! Embed: decode source -> YCbCr -> forward DCT per block -> snap selected
//! coefficients to the QIM lattice -> inverse DCT -> re-encode JPEG at quality 95.
//! Extract: decode JPEG -> forward DCT -> read lattice phase of the same
//! coefficients -> soft chip (bit, confidence).

use crate::error::{Error, ErrorKind, Result};
use crate::frame::{bootstrap_dither, payload_dither, seeded_permutation, SoftChip};
use jpeg_decoder::{Decoder, PixelFormat};
use jpeg_encoder::{ColorType, Encoder};
use std::io::Cursor;

pub const SLOTS: [(usize, usize); 12] = [(0, 3), (3, 0), (1, 2), (2, 1), (2, 2), (3, 1), (1, 3), (3, 2), (0, 2), (2, 0), (1, 1), (4, 0)];
pub const SLOTS_PER_BLOCK: usize = SLOTS.len();
pub const MAX_DIM: u32 = 8192;
pub const MIN_DIM: u32 = 256;
pub const BOOTSTRAP_CHIPS: usize = 255 * 8;
pub const ENCODE_QUALITY: u8 = 95;

pub struct Luma {
    pub w: usize,
    pub h: usize,
    pub bw: usize,
    pub bh: usize,
    pub y: Vec<f32>,
}

#[derive(Clone, Copy)]
struct Lab {
    cb: i16,
    cr: i16,
}

pub struct Carrier {
    pub luma: Luma,
    chroma: Vec<Lab>,
}

fn cos_table() -> [[f32; 8]; 8] {
    let mut t = [[0f32; 8]; 8];
    for m in 0..8 {
        let c = if m == 0 { (0.125f32).sqrt() } else { (0.25f32).sqrt() };
        for n in 0..8 {
            t[m][n] = c * ((std::f32::consts::PI / 16.0) * ((2 * n + 1) as f32) * (m as f32)).cos();
        }
    }
    t
}

fn fdct(p: &[[f32; 8]; 8]) -> [[f32; 8]; 8] {
    let t = cos_table();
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

fn idct(c: &[[f32; 8]; 8]) -> [[f32; 8]; 8] {
    let t = cos_table();
    // inverse = transpose products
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

pub fn decode_image(bytes: &[u8]) -> Result<Carrier> {
    let mut dec = Decoder::new(Cursor::new(bytes));
    let pixels = dec.decode().map_err(|_| Error::new(ErrorKind::MalformedImage, "not a decodable JPEG"))?;
    let info = dec.info().ok_or_else(|| Error::new(ErrorKind::MalformedImage, "missing image info"))?;
    if info.width == 0 || info.height == 0 || info.width as u32 > MAX_DIM || info.height as u32 > MAX_DIM {
        return Err(Error::new(ErrorKind::MalformedImage, "unsupported dimensions"));
    }
    let (w, h) = (info.width as usize, info.height as usize);
    let rgb: Vec<[u8; 3]> = match info.pixel_format {
        PixelFormat::L8 => pixels.iter().map(|&v| [v, v, v]).collect(),
        PixelFormat::RGB24 => pixels.chunks_exact(3).map(|c| [c[0], c[1], c[2]]).collect(),
        PixelFormat::CMYK32 => pixels.chunks_exact(4).map(|c| [255 - c[0], 255 - c[1], 255 - c[2]]).collect(),
        _ => return Err(Error::new(ErrorKind::MalformedImage, "unsupported pixel format")),
    };
    if rgb.len() != w * h {
        return Err(Error::new(ErrorKind::MalformedImage, "pixel count mismatch"));
    }
    Ok(ycc_from_rgb(w, h, &rgb))
}

fn ycc_from_rgb(w: usize, h: usize, rgb: &[[u8; 3]]) -> Carrier {
    let mut y = Vec::with_capacity(w * h);
    let mut chroma = Vec::with_capacity(w * h);
    for p in rgb {
        let (r, g, b) = (p[0] as f32, p[1] as f32, p[2] as f32);
        y.push(0.299 * r + 0.587 * g + 0.114 * b);
        chroma.push(Lab { cb: (-0.168736 * r - 0.331264 * g + 0.5 * b) as i16, cr: (0.5 * r - 0.418688 * g - 0.081312 * b) as i16 });
    }
    let bw = w / 8;
    let bh = h / 8;
    Carrier { luma: Luma { w, h, bw, bh, y }, chroma }
}

pub fn encode_jpeg(car: &Carrier) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let enc = Encoder::new(&mut out, ENCODE_QUALITY);
    let mut rgb = Vec::with_capacity(car.luma.w * car.luma.h * 3);
    for (i, &yv) in car.luma.y.iter().enumerate() {
        let y = yv.clamp(0.0, 255.0);
        let c = car.chroma[i];
        let r = y + 1.402 * c.cr as f32;
        let g = y - 0.344136 * c.cb as f32 - 0.714136 * c.cr as f32;
        let b = y + 1.772 * c.cb as f32;
        rgb.push(r.clamp(0.0, 255.0).round() as u8);
        rgb.push(g.clamp(0.0, 255.0).round() as u8);
        rgb.push(b.clamp(0.0, 255.0).round() as u8);
    }
    enc.encode(&rgb, car.luma.w as u16, car.luma.h as u16, ColorType::Rgb)
        .map_err(|e| Error::new(ErrorKind::Internal, e.to_string()))?;
    Ok(out)
}

/// Recompress an embedded image with the JPEG encoder at `quality` (for tests/measurement).
pub fn recompress(bytes: &[u8], quality: u8) -> Result<Vec<u8>> {
    let car = decode_image(bytes)?;
    let mut out = Vec::new();
    let enc = Encoder::new(&mut out, quality);
    let mut rgb = Vec::with_capacity(car.luma.w * car.luma.h * 3);
    for (i, &yv) in car.luma.y.iter().enumerate() {
        let c = car.chroma[i];
        let y = yv;
        let r = y + 1.402 * c.cr as f32;
        let g = y - 0.344136 * c.cb as f32 - 0.714136 * c.cr as f32;
        let b = y + 1.772 * c.cb as f32;
        rgb.push(r.clamp(0.0, 255.0).round() as u8);
        rgb.push(g.clamp(0.0, 255.0).round() as u8);
        rgb.push(b.clamp(0.0, 255.0).round() as u8);
    }
    enc.encode(&rgb, car.luma.w as u16, car.luma.h as u16, ColorType::Rgb)
        .map_err(|e| Error::new(ErrorKind::Internal, e.to_string()))?;
    Ok(out)
}

impl Carrier {
    pub fn total_positions(&self) -> usize {
        self.luma.bw * self.luma.bh * SLOTS_PER_BLOCK
    }

    /// Seed-independent, spread bootstrap positions (2040).
    pub fn bootstrap_positions(&self) -> Vec<(usize, u8)> {
        let total = self.total_positions();
        let mut v = Vec::with_capacity(BOOTSTRAP_CHIPS);
        for i in 0..BOOTSTRAP_CHIPS {
            let p = i * total / BOOTSTRAP_CHIPS;
            v.push((p / SLOTS_PER_BLOCK, (p % SLOTS_PER_BLOCK) as u8));
        }
        v
    }

    /// Shuffled payload positions excluding bootstrap positions; exactly `count` entries.
    pub fn payload_positions(&self, seed: &[u8; 32], count: usize) -> Vec<(usize, u8)> {
        let total = self.total_positions();
        let mut boot = vec![false; total];
        for (b, s) in self.bootstrap_positions() {
            boot[b * SLOTS_PER_BLOCK + s as usize] = true;
        }
        let perm = seeded_permutation(seed, total);
        let mut v = Vec::with_capacity(count.min(total));
        for p in perm {
            if !boot[p as usize] && v.len() < count {
                let p = p as usize;
            v.push((p / SLOTS_PER_BLOCK, (p % SLOTS_PER_BLOCK) as u8));
            }
        }
        v
    }

    fn block(&self, b: usize) -> [[f32; 8]; 8] {
        let bx = (b % self.luma.bw) * 8;
        let by = (b / self.luma.bw) * 8;
        let mut p = [[0f32; 8]; 8];
        for yy in 0..8 {
            let row = (by + yy) * self.luma.w + bx;
            for xx in 0..8 {
                p[yy][xx] = self.luma.y[row + xx] - 128.0;
            }
        }
        p
    }

    fn write_block(&mut self, b: usize, p: &[[f32; 8]; 8]) {
        let bx = (b % self.luma.bw) * 8;
        let by = (b / self.luma.bw) * 8;
        for yy in 0..8 {
            let row = (by + yy) * self.luma.w + bx;
            for xx in 0..8 {
                self.luma.y[row + xx] = (p[yy][xx] + 128.0).clamp(0.0, 255.0).round();
            }
        }
    }

    /// Embed chips at `positions` using `dithers[i]` for chip i.
    pub fn embed_chips(&mut self, positions: &[(usize, u8)], chips: &[bool], dithers: &[f32], delta: f32) -> Result<()> {
        if positions.len() != chips.len() || chips.len() != dithers.len() {
            return Err(Error::new(ErrorKind::InvalidParameters, "chip/position mismatch"));
        }
        // group by block
        let mut per_block: Vec<Vec<(usize, bool, f32)>> = vec![Vec::new(); self.luma.bw * self.luma.bh];
        for (i, &(b, s)) in positions.iter().enumerate() {
            if b >= per_block.len() {
                return Err(Error::new(ErrorKind::InvalidParameters, "position out of range"));
            }
            per_block[b].push((s as usize, chips[i], dithers[i]));
        }
        for (b, list) in per_block.iter().enumerate() {
            if list.is_empty() {
                continue;
            }
            let mut c = fdct(&self.block(b));
            for &(s, bit, d) in list {
                let (u, v) = SLOTS[s];
                c[u][v] = qim_embed(c[u][v], bit, d, delta);
            }
            let p = idct(&c);
            self.write_block(b, &p);
        }
        Ok(())
    }

    pub fn read_chips(&self, positions: &[(usize, u8)], dithers: &[f32], delta: f32) -> Vec<SoftChip> {
        // cache per-block coefficients
        let mut cache: Vec<Option<[f32; SLOTS_PER_BLOCK]>> = vec![None; self.luma.bw * self.luma.bh];
        let mut out = Vec::with_capacity(positions.len());
        for (i, &(b, s)) in positions.iter().enumerate() {
            if cache[b].is_none() {
                let c = fdct(&self.block(b));
                let mut vals = [0f32; SLOTS_PER_BLOCK];
                for (k, &(u, v)) in SLOTS.iter().enumerate() {
                    vals[k] = c[u][v];
                }
                cache[b] = Some(vals);
            }
            let c = cache[b].unwrap()[s as usize];
            out.push(qim_decode(c, dithers[i], delta));
        }
        out
    }
}

pub fn dithers_for(count: usize, delta: f32, seed: Option<&[u8; 32]>) -> Vec<f32> {
    (0..count)
        .map(|i| match seed {
            Some(s) => payload_dither(s, i, delta),
            None => bootstrap_dither(i, delta),
        })
        .collect()
}

pub fn make_seed() -> [u8; 32] {
    use rand::RngCore;
    let mut s = [0u8; 32];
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
