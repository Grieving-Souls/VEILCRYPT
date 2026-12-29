//! Recovery measurement harness (self-contained, no Python).
//!
//! Usage: cargo run --release --example measure -- <out_json> [work_dir]
//!
//! Builds a corpus of synthetic images, embeds a fixed UTF-8 note at each
//! profile, applies transformations with the `image` crate's resamplers and
//! filters (independent of the signal code) plus JPEG recompression, and
//! reports exact-message recovery, PSNR, size and timing as JSON and markdown.
//!
//! The published table in docs/MEASUREMENTS.md additionally uses the
//! independent Pillow / libjpeg-turbo harness in scripts/cwtest.py.

use cryptwell::frame::Profile;
use cryptwell::jpeg_signal;
use cryptwell::{embed, extract, keys};
use image::{imageops, RgbImage};
use std::path::PathBuf;
use std::time::Instant;

const FIXTURE: &str = "Meeting at 18:30 behind the old library. Bring the blue folder.\n会議は18時30分、古い図書館の裏で。青いフォルダを持ってきてください。\nПривет, встреча в 18:30 👨‍👩‍👧‍👦🧠 — vérifiez le code ✓\n";

#[derive(Clone, Copy)]
enum Kind {
    Photo,
    Document,
    Flat,
    Dark,
}

fn make_image(kind: Kind, w: u32, h: u32) -> RgbImage {
    let mut state = 0x1234_5678_9abc_def0u64;
    let mut rnd = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    RgbImage::from_fn(w, h, |x, y| {
        let (fx, fy) = (x as f32 / w as f32, y as f32 / h as f32);
        let n = ((rnd() >> 40) as i32 % 25) - 12;
        let (r, g, b) = match kind {
            Kind::Photo => {
                if fy < 0.55 + 0.05 * (fx * 6.0).sin() {
                    let t = fy / 0.55;
                    let sky = (90.0 + 125.0 * t + 20.0 * (fx * 9.0).sin()) as i32;
                    (sky, sky - 30, sky + 35)
                } else {
                    let t = (fy - 0.55) / 0.45;
                    (70 + 60 * t as i32, 110 + 20 * t as i32, 50 + 20 * t as i32)
                }
            }
            Kind::Document => {
                if (x / 8 * 7 + y / 8 * 3) % 5 == 0 && y % 8 >= 2 && y % 8 < 6 && x % 8 >= 1 {
                    (0, 0, 0)
                } else {
                    (255, 255, 255)
                }
            }
            Kind::Flat => (180, 170, 160),
            Kind::Dark => (10 + n / 2, 10 + n / 2, 14 + n / 2),
        };
        let noise = match kind {
            Kind::Photo => n,
            Kind::Flat => n / 3,
            _ => 0,
        };
        image::Rgb([(r + noise).clamp(0, 255) as u8, (g + noise).clamp(0, 255) as u8, (b + noise).clamp(0, 255) as u8])
    })
}

fn to_jpeg(img: &RgbImage, quality: u8) -> Vec<u8> {
    let mut out = Vec::new();
    let mut enc = jpeg_encoder::Encoder::new(&mut out, quality);
    enc.encode(img.as_raw(), img.width() as u16, img.height() as u16, jpeg_encoder::ColorType::Rgb).unwrap();
    out
}

fn from_carrier(bytes: &[u8]) -> RgbImage {
    let car = jpeg_signal::decode_source(bytes).unwrap();
    RgbImage::from_fn(car.w as u32, car.h as u32, |x, y| {
        let i = y as usize * car.w + x as usize;
        let (yv, cb, cr) = (car.y[i], car.cb[i] - 128.0, car.cr[i] - 128.0);
        image::Rgb([
            (yv + 1.402 * cr).clamp(0.0, 255.0) as u8,
            (yv - 0.344136 * cb - 0.714136 * cr).clamp(0.0, 255.0) as u8,
            (yv + 1.772 * cb).clamp(0.0, 255.0) as u8,
        ])
    })
}

fn luma_psnr(a: &[u8], b: &[u8]) -> f32 {
    let mut se = 0f64;
    for (p, q) in a.chunks_exact(3).zip(b.chunks_exact(3)) {
        let ya = 0.299 * p[0] as f64 + 0.587 * p[1] as f64 + 0.114 * p[2] as f64;
        let yb = 0.299 * q[0] as f64 + 0.587 * q[1] as f64 + 0.114 * q[2] as f64;
        se += (ya - yb) * (ya - yb);
    }
    let mse = se / (a.len() / 3) as f64;
    if mse == 0.0 {
        f32::INFINITY
    } else {
        (10.0 * (255.0f64 * 255.0 / mse).log10()) as f32
    }
}

fn add_noise(img: &RgbImage, sigma: f32) -> RgbImage {
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    RgbImage::from_fn(img.width(), img.height(), |x, y| {
        let p = img.get_pixel(x, y);
        let mut g = [0f32; 3];
        for v in g.iter_mut() {
            let mut u1 = 0.0f32;
            let mut u2 = 0.0f32;
            for (k, u) in [&mut u1, &mut u2].into_iter().enumerate() {
                for _ in 0..3 {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                }
                let _ = k;
                *u = ((state >> 11) as f32 + 1.0) / ((1u64 << 53) as f32 + 2.0);
            }
            *v = (-2.0 * u1.ln()).sqrt() * (2.0 * std::f32::consts::PI * u2).cos();
        }
        image::Rgb([(p.0[0] as f32 + sigma * g[0]).clamp(0.0, 255.0) as u8, (p.0[1] as f32 + sigma * g[1]).clamp(0.0, 255.0) as u8, (p.0[2] as f32 + sigma * g[2]).clamp(0.0, 255.0) as u8])
    })
}

fn transform(img: &RgbImage, name: &str) -> Option<Vec<u8>> {
    let (w, h) = (img.width(), img.height());
    let out: Option<RgbImage> = match name {
        "none" => Some(img.clone()),
        "q95" | "q75" | "q50" | "q40" | "q30" | "q20" => return Some(to_jpeg(img, name[1..].parse().unwrap())),
        "resize-75" => Some(imageops::resize(img, w * 3 / 4, h * 3 / 4, imageops::FilterType::Lanczos3)),
        "resize-50" => Some(imageops::resize(img, w / 2, h / 2, imageops::FilterType::Lanczos3)),
        "resize-150" => Some(imageops::resize(img, w * 3 / 2, h * 3 / 2, imageops::FilterType::Lanczos3)),
        "crop-8" => Some(imageops::crop_imm(img, 0, 0, w - 8, h - 8).to_image()),
        "crop-1" => Some(imageops::crop_imm(img, 0, 0, w - 1, h - 1).to_image()),
        "rotate-90" => Some(imageops::rotate90(img)),
        "rotate-180" => Some(imageops::rotate180(img)),
        "flip-h" => Some(imageops::flip_horizontal(img)),
        "blur-1" => Some(imageops::blur(img, 1.0)),
        "unsharp" => Some(imageops::unsharpen(img, 2.0, 150)),
        "brightness" => Some(imageops::brighten(img, 12)),
        "contrast" => Some(imageops::contrast(img, 1.05)),
        "noise-1" => Some(add_noise(img, 1.0)),
        _ => None,
    };
    // Every transform is followed by a platform-like recompression at quality 90
    // (the "none" case keeps the carrier as written).
    out.map(|im| if name == "none" { to_jpeg(&im, 100) } else { to_jpeg(&im, 90) })
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let out_json = PathBuf::from(args.get(1).map(String::as_str).unwrap_or("docs/measurements.json"));
    let work = PathBuf::from(args.get(2).map(String::as_str).unwrap_or("/tmp/cw-measure"));
    std::fs::create_dir_all(&work).unwrap();

    let sender = keys::generate().unwrap();
    let receiver = keys::generate().unwrap();
    let passphrase = b"correct horse battery staple";
    let corpus: Vec<(Kind, &str, u32, u32)> = vec![
        (Kind::Photo, "photo", 1024, 1024),
        (Kind::Photo, "photo-hd", 1920, 1080),
        (Kind::Photo, "photo-small", 640, 640),
        (Kind::Document, "document", 1024, 1024),
        (Kind::Flat, "flat", 1024, 1024),
        (Kind::Dark, "dark", 1024, 1024),
    ];
    let transforms = [
        "none", "q95", "q75", "q50", "q40", "q30", "q20", "resize-75", "resize-50", "resize-150", "crop-8", "crop-1", "rotate-90", "rotate-180", "flip-h", "blur-1", "unsharp",
        "brightness", "contrast", "noise-1",
    ];

    let mut results: Vec<serde_json::Value> = Vec::new();
    println!("| image | profile | transform | recovery | extract ms | PSNR dB | carrier KiB |");
    println!("|---|---|---|---|---|---|---|");
    for (kind, cname, w, h) in &corpus {
        let src = to_jpeg(&make_image(*kind, *w, *h), 92);
        let src_img = image::load_from_memory(&src).unwrap().to_rgb8();
        for profile in [Profile::BALANCED, Profile::ROBUST] {
            let embedded = match embed(&src, FIXTURE.as_bytes(), passphrase, &sender.public, &receiver.public, profile) {
                Ok(e) => e,
                Err(e) => {
                    println!("| {cname} | {} | (embed refused) | - | - | - | - |", profile.name);
                    eprintln!("embed {cname} {}: {e}", profile.name);
                    continue;
                }
            };
            let psnr = luma_psnr(src_img.as_raw(), from_carrier(&embedded).as_raw());
            std::fs::write(work.join(format!("{cname}-{}-carrier.jpg", profile.name)), &embedded).unwrap();
            for t in transforms {
                let Some(bytes) = transform(&from_carrier(&embedded), t) else { continue };
                let t0 = Instant::now();
                let outcome = extract(&bytes, passphrase, &receiver.private);
                let ms = t0.elapsed().as_millis();
                let ok = outcome.as_ref().map(|m| m.as_slice() == FIXTURE.as_bytes()).unwrap_or(false);
                let failure = match &outcome {
                    Ok(_) => String::new(),
                    Err(e) => format!("{:?}", e.kind),
                };
                println!("| {cname} | {} | {t} | {} | {ms} | {psnr:.2} | {:.1} |", profile.name, if ok { "yes" } else { "no" }, embedded.len() as f32 / 1024.0);
                results.push(serde_json::json!({
                    "image": cname, "profile": profile.name, "transform": t, "recovered": ok, "failure": failure,
                    "extract_ms": ms, "psnr_db": psnr, "carrier_bytes": embedded.len(), "source_bytes": src.len(),
                }));
            }
        }
    }
    let report = serde_json::json!({ "fixture_bytes": FIXTURE.len(), "results": results });
    std::fs::create_dir_all(out_json.parent().unwrap()).unwrap();
    std::fs::write(&out_json, serde_json::to_string_pretty(&report).unwrap()).unwrap();
    eprintln!("wrote {}", out_json.display());
}
