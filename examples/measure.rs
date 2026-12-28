//! Recovery measurement harness.
//!
//! Usage: cargo run --release --example measure -- <work_dir> <out_json> [python]
//!
//! Builds a reproducible corpus, embeds a fixed UTF-8 fixture at each profile,
//! applies named transformations with an independent JPEG encoder (Pillow /
//! libjpeg-turbo) and reports exact-message recovery, PSNR, size and runtime.

use cryptwell::frame::Profile;
use cryptwell::jpeg_signal;
use cryptwell::{embed, extract, keys};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

const FIXTURE: &str = "Meeting at 18:30 behind the old library. Bring the blue folder.\n会議は18時30分、古い図書館の裏で。青いフォルダを持ってきてください。\nПривет, встреча в 18:30 👨‍👩‍👧‍👦🧠 — vérifiez le code ✓\n";

#[derive(Clone, Copy)]
enum Kind {
    Photo,
    Gradient,
    Texture,
    Flat,
}

fn make_image(kind: Kind, w: usize, h: usize) -> Vec<u8> {
    let mut rgb = Vec::with_capacity(w * h * 3);
    let mut state = 0x1234_5678_9abc_def0u64;
    let mut rnd = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for y in 0..h {
        for x in 0..w {
            let (fx, fy) = (x as f32 / w as f32, y as f32 / h as f32);
            let n = ((rnd() >> 40) as i32 % 25) - 12;
            let (r, g, b) = match kind {
                Kind::Photo => {
                    let sky = (210.0 - 120.0 * fy + 20.0 * (fx * 9.0).sin()) as i32;
                    let ground = (60.0 + 40.0 * (fx * 4.0 + fy * 7.0).sin()) as i32;
                    if fy < 0.55 + 0.05 * (fx * 6.0).sin() { (sky, sky - 30, sky - 70) } else { (ground + 40, ground + 60, ground) }
                }
                Kind::Gradient => {
                    let v = (127.5 + 120.0 * (fx - 0.5)) as i32;
                    (v, (127.5 + 120.0 * (fy - 0.5)) as i32, 128)
                }
                Kind::Texture => {
                    let t = ((fx * 90.0 + (fy * 70.0).sin() * 3.0).sin() * 60.0) as i32 + 128;
                    (t, 255 - t, (t + 128) % 256)
                }
                Kind::Flat => (180, 170, 160),
            };
            let noise = match kind {
                Kind::Photo => n,
                Kind::Gradient => n / 2,
                Kind::Texture => 0,
                Kind::Flat => n / 3,
            };
            rgb.push((r + noise).clamp(0, 255) as u8);
            rgb.push((g + noise).clamp(0, 255) as u8);
            rgb.push((b + noise).clamp(0, 255) as u8);
        }
    }
    let mut out = Vec::new();
    let enc = jpeg_encoder::Encoder::new(&mut out, 92);
    enc.encode(&rgb, w as u16, h as u16, jpeg_encoder::ColorType::Rgb).unwrap();
    out
}

fn psnr_y(a: &[u8], b: &[u8]) -> f32 {
    let ca = jpeg_signal::decode_image(a).unwrap();
    let cb = jpeg_signal::decode_image(b).unwrap();
    jpeg_signal::psnr(&ca.luma.y, &cb.luma.y)
}

struct Case {
    name: String,
    path: PathBuf,
}

fn transform(python: &str, script: &Path, src: &Path, work: &Path, name: &str, op: &str, args: &[&str]) -> Option<Case> {
    let dst = work.join(format!("{name}.jpg"));
    let status = Command::new(python)
        .arg("-I")
        .arg(script)
        .arg(src)
        .arg(&dst)
        .arg(op)
        .args(args)
        .status()
        .ok()?;
    if !status.success() {
        return None;
    }
    Some(Case { name: name.to_string(), path: dst })
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let work = PathBuf::from(args.get(1).map(String::as_str).unwrap_or("/tmp/cw-measure"));
    let out_json = PathBuf::from(args.get(2).map(String::as_str).unwrap_or("docs/measurements.json"));
    let python = args.get(3).cloned().unwrap_or_else(|| "python3".to_string());
    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("scripts/transform.py");
    std::fs::create_dir_all(&work).unwrap();

    let sender = keys::generate().unwrap();
    let receiver = keys::generate().unwrap();
    let passphrase = b"correct horse battery staple";
    let corpus: Vec<(Kind, &str, usize, usize)> = vec![
        (Kind::Photo, "photo", 1024, 1024),
        (Kind::Gradient, "gradient", 1024, 1024),
        (Kind::Texture, "texture", 1024, 1024),
        (Kind::Photo, "photo-hd", 1920, 1080),
        (Kind::Photo, "photo-small", 640, 640),
    ];
    let transforms: Vec<(&str, &str, Vec<&str>)> = vec![
        ("none", "none", vec![]),
        ("q95", "recompress", vec!["95"]),
        ("q85", "recompress", vec!["85"]),
        ("q75", "recompress", vec!["75"]),
        ("q60", "recompress", vec!["60"]),
        ("q50", "recompress", vec!["50"]),
        ("q40", "recompress", vec!["40"]),
        ("q30", "recompress", vec!["30"]),
        ("q75x2", "recompress-n", vec!["75", "2"]),
        ("q75x3", "recompress-n", vec!["75", "3"]),
        ("q50x3", "recompress-n", vec!["50", "3"]),
        ("q75-strip", "quality-strip", vec!["75"]),
        ("resize50", "resize", vec!["50"]),
        ("crop75", "crop", vec!["75"]),
    ];

    let mut results: Vec<serde_json::Value> = Vec::new();
    println!("| image | profile | transform | recovery | extract ms | PSNR dB | embedded KiB |");
    println!("|---|---|---|---|---|---|---|");
    let mut any_pillow = false;
    for (kind, cname, w, h) in &corpus {
        let src_path = work.join(format!("{cname}-src.jpg"));
        std::fs::write(&src_path, make_image(*kind, *w, *h)).unwrap();
        let src = std::fs::read(&src_path).unwrap();
        for profile in [Profile::BALANCED, Profile::ROBUST] {
            let t0 = Instant::now();
            let embedded = match embed(&src, FIXTURE.as_bytes(), passphrase, &sender.public, &receiver.public, profile) {
                Ok(e) => e,
                Err(e) => {
                    println!("| {cname} | {} | (embed refused) | - | - | - | - |", profile.name);
                    eprintln!("embed {cname} {}: {e}", profile.name);
                    continue;
                }
            };
            let embed_ms = t0.elapsed().as_millis();
            let psnr = psnr_y(&src, &embedded);
            let emb_path = work.join(format!("{cname}-{}-embedded.jpg", profile.name));
            std::fs::write(&emb_path, &embedded).unwrap();
            let inspect = cryptwell::inspect(&embedded).unwrap();
            eprintln!("{cname} {}: embed {embed_ms} ms, PSNR {psnr:.2} dB, capacity balanced {} robust {}", profile.name, inspect.capacity_balanced, inspect.capacity_robust);
            for (tname, op, targs) in &transforms {
                let case = if *op == "none" {
                    Some(Case { name: tname.to_string(), path: emb_path.clone() })
                } else {
                    let c = transform(&python, &script, &emb_path, &work, &format!("{cname}-{}-{tname}", profile.name), op, targs);
                    if c.is_some() {
                        any_pillow = true;
                    }
                    c
                };
                let Some(case) = case else {
                    println!("| {cname} | {} | {tname} | (tool unavailable) | - | - | - |", profile.name);
                    continue;
                };
                let bytes = std::fs::read(&case.path).unwrap();
                let t1 = Instant::now();
                let outcome = extract(&bytes, passphrase, &receiver.private);
                let extract_ms = t1.elapsed().as_millis();
                let ok = outcome.as_ref().map(|m| m.as_slice() == FIXTURE.as_bytes()).unwrap_or(false);
                let detail = match &outcome {
                    Ok(_) => String::new(),
                    Err(e) => format!("{:?}", e.kind),
                };
                println!("| {cname} | {} | {tname} | {} | {extract_ms} | {psnr:.2} | {:.1} |", profile.name, if ok { "yes" } else { "no" }, embedded.len() as f32 / 1024.0);
                if !ok {
                    eprintln!("    failure: {detail}");
                }
                results.push(serde_json::json!({
                    "image": cname, "width": w, "height": h, "profile": profile.name, "transform": tname,
                    "recovered": ok, "failure": detail, "extract_ms": extract_ms, "embed_ms": embed_ms,
                    "psnr_db": psnr, "embedded_bytes": embedded.len(), "source_bytes": src.len(),
                    "capacity_balanced": inspect.capacity_balanced, "capacity_robust": inspect.capacity_robust,
                }));
            }
        }
    }
    let report = serde_json::json!({
        "fixture_bytes": FIXTURE.len(),
        "pillow_available": any_pillow,
        "results": results,
    });
    std::fs::create_dir_all(out_json.parent().unwrap()).unwrap();
    std::fs::write(&out_json, serde_json::to_string_pretty(&report).unwrap()).unwrap();
    eprintln!("wrote {}", out_json.display());
}
