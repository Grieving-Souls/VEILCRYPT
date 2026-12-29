//! Regenerate the format v2 interoperability fixture set in `fixtures/v2`.
//!
//! Usage: cargo run --release --example make_fixtures
//!
//! Keys are generated fresh; the output of one run is committed and the
//! carriers it produced become the reference vectors every implementation
//! must decode with either private key and the fixture passphrase.

use cryptwell::frame::Profile;
use cryptwell::keys::{self, KeyKind};
use cryptwell::{embed, extract};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

const PASSPHRASE: &[u8] = b"fixture-passphrase-2026";
const MESSAGE: &str = "Cryptwell v2 fixture: meeting at 18:30 behind the old library.\n会議は18時30分、古い図書館の裏で。青いフォルダを持ってきてください。\nПривет, встреча в 18:30 ✓\n";

fn sample_photo(w: usize, h: usize) -> Vec<u8> {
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
            let (r, g, b) = if fy < 0.55 + 0.05 * (fx * 6.0).sin() {
                let t = fy / 0.55;
                let sky = (90.0 + 125.0 * t + 20.0 * (fx * 9.0).sin()) as i32;
                (sky, sky - 30, sky + 35)
            } else {
                let t = (fy - 0.55) / 0.45;
                (70 + 60 * t as i32, 110 + 20 * t as i32, 50 + 20 * t as i32)
            };
            rgb.push((r + n).clamp(0, 255) as u8);
            rgb.push((g + n).clamp(0, 255) as u8);
            rgb.push((b + n).clamp(0, 255) as u8);
        }
    }
    let mut out = Vec::new();
    let enc = jpeg_encoder::Encoder::new(&mut out, 92);
    enc.encode(&rgb, w as u16, h as u16, jpeg_encoder::ColorType::Rgb).unwrap();
    out
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn write(dir: &Path, name: &str, data: &[u8]) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, data).unwrap();
    println!("{name}: {} bytes", data.len());
    p
}

fn main() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/v2");
    std::fs::create_dir_all(&dir).unwrap();
    let sender = keys::generate().unwrap();
    let receiver = keys::generate().unwrap();
    let mut sums: Vec<String> = Vec::new();
    let mut files: Vec<PathBuf> = Vec::new();

    files.push(write(&dir, "message.txt", MESSAGE.as_bytes()));
    files.push(write(&dir, "sender.key", &keys::serialize(KeyKind::Private, &sender.private)));
    files.push(write(&dir, "sender.key.pub", &keys::serialize(KeyKind::Public, &sender.public)));
    files.push(write(&dir, "receiver.key", &keys::serialize(KeyKind::Private, &receiver.private)));
    files.push(write(&dir, "receiver.key.pub", &keys::serialize(KeyKind::Public, &receiver.public)));

    let src = sample_photo(1024, 1024);
    for (profile, name) in [(Profile::BALANCED, "carrier-balanced.jpg"), (Profile::ROBUST, "carrier-robust.jpg")] {
        let carrier = embed(&src, MESSAGE.as_bytes(), PASSPHRASE, &sender.public, &receiver.public, profile).unwrap();
        for key in [&sender.private, &receiver.private] {
            let out = extract(&carrier, PASSPHRASE, key).unwrap();
            assert_eq!(out.as_slice(), MESSAGE.as_bytes());
        }
        files.push(write(&dir, name, &carrier));
    }
    for f in &files {
        let d = Sha256::digest(std::fs::read(f).unwrap());
        sums.push(format!("{}  {}", hex(&d), f.file_name().unwrap().to_str().unwrap()));
    }
    write(&dir, "SHA256SUMS", sums.join("\n").as_bytes());
    println!("message sha256: {}", hex(&Sha256::digest(MESSAGE.as_bytes())));
    println!("wrote {}", dir.display());
}
