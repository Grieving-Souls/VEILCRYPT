//! CLI integration tests: real binary, real files, stable exit codes.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_cryptwell")
}

struct Tmp(PathBuf);
impl Tmp {
    fn new(name: &str) -> Tmp {
        let p = std::env::temp_dir().join(format!("cryptwell-cli-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Tmp(p)
    }
    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(args: &[&str], stdin_bytes: Option<&[u8]>) -> (i32, String, String) {
    let mut cmd = Command::new(bin());
    cmd.args(args);
    match stdin_bytes {
        Some(b) => {
            cmd.stdin(Stdio::from(stdin_file(b)));
        }
        None => {
            cmd.stdin(Stdio::null());
        }
    }
    let out = cmd.output().expect("run cryptwell");
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
}

fn stdin_file(data: &[u8]) -> fs::File {
    let path = std::env::temp_dir().join(format!("cryptwell-stdin-{}-{}.txt", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    fs::write(&path, data).unwrap();
    let f = fs::File::open(&path).unwrap();
    let _ = fs::remove_file(&path);
    f
}

fn source_image(path: &Path, w: u16, h: u16) {
    let mut rgb = Vec::new();
    for y in 0..h {
        for x in 0..w {
            rgb.push((x * 255 / w) as u8);
            rgb.push((y * 255 / h) as u8);
            rgb.push(((x + y) % 256) as u8);
        }
    }
    let mut out = std::fs::File::create(path).unwrap();
    let enc = jpeg_encoder::Encoder::new(&mut out, 90);
    enc.encode(&rgb, w, h, jpeg_encoder::ColorType::Rgb).unwrap();
}

fn setup(t: &Tmp) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
    let (code, _, err) = run(&["keygen", "--out", t.path("alice.key").to_str().unwrap()], None);
    assert_eq!(code, 0, "{err}");
    let (code, _, err) = run(&["keygen", "--out", t.path("bob.key").to_str().unwrap()], None);
    assert_eq!(code, 0, "{err}");
    (t.path("alice.key"), t.path("alice.key.pub"), t.path("bob.key"), t.path("bob.key.pub"))
}

#[test]
fn keygen_permissions_and_no_overwrite() {
    let t = Tmp::new("keygen");
    let (code, out, err) = run(&["keygen", "--out", t.path("k.key").to_str().unwrap()], None);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("fingerprint:"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(t.path("k.key")).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    let (code, _, err) = run(&["keygen", "--out", t.path("k.key").to_str().unwrap()], None);
    assert_eq!(code, 5);
    assert!(err.contains("already exists"));
    // Private key must never be loadable as a public key (exit 3: key error).
    let (code, _, err) = run(&["embed", "--input", "x", "--output", "y", "--sender-pub", t.path("k.key").to_str().unwrap(), "--receiver-pub", t.path("k.key.pub").to_str().unwrap(), "--passphrase-fd", "0"], Some(b"passphrase123\n"));
    assert_eq!(code, 3);
    assert!(err.contains("not a public key"));
}

#[test]
fn embed_extract_both_recipients() {
    let t = Tmp::new("roundtrip");
    let (alice, alice_pub, bob, bob_pub) = setup(&t);
    let src = t.path("src.jpg");
    source_image(&src, 768, 768);
    let msg = "Hello from Cryptwell 👨‍👩‍👧‍👦\n второй line ✓\n";
    fs::write(t.path("msg.txt"), msg).unwrap();
    let out = t.path("carrier.jpg");
    let (code, _, err) = run(
        &["embed", "--input", src.to_str().unwrap(), "--output", out.to_str().unwrap(), "--sender-pub", alice_pub.to_str().unwrap(), "--receiver-pub", bob_pub.to_str().unwrap(), "--message-file", t.path("msg.txt").to_str().unwrap(), "--passphrase-fd", "0"],
        Some(b"correct horse battery\n"),
    );
    assert_eq!(code, 0, "{err}");
    assert!(!out.exists() || fs::metadata(&out).unwrap().len() > 1000);
    for key in [&alice, &bob] {
        let (code, stdout, err) = run(&["extract", "--input", out.to_str().unwrap(), "--key", key.to_str().unwrap(), "--passphrase-fd", "0"], Some(b"correct horse battery\n"));
        assert_eq!(code, 0, "{err}");
        assert_eq!(stdout, msg);
    }
    // Output file must not be silently overwritten.
    let (code, _, err) = run(&["embed", "--input", src.to_str().unwrap(), "--output", out.to_str().unwrap(), "--sender-pub", alice_pub.to_str().unwrap(), "--receiver-pub", bob_pub.to_str().unwrap(), "--message-file", t.path("msg.txt").to_str().unwrap(), "--passphrase-fd", "0"], Some(b"correct horse battery\n"));
    assert_eq!(code, 5);
    assert!(err.contains("already exists"));
}

#[test]
fn wrong_passphrase_and_plain_image_fail_without_output() {
    let t = Tmp::new("negative");
    let (alice, alice_pub, _, bob_pub) = setup(&t);
    let src = t.path("src.jpg");
    source_image(&src, 768, 768);
    let out = t.path("carrier.jpg");
    let (code, _, err) = run(&["embed", "--input", src.to_str().unwrap(), "--output", out.to_str().unwrap(), "--sender-pub", alice_pub.to_str().unwrap(), "--receiver-pub", bob_pub.to_str().unwrap(), "--message-file", "/dev/null", "--passphrase-fd", "0", "--force"], Some(b"correct horse battery\n"));
    // empty message is refused
    assert_eq!(code, 1, "{err}");
    fs::write(t.path("m.txt"), "secret text").unwrap();
    let (code, _, err) = run(&["embed", "--input", src.to_str().unwrap(), "--output", out.to_str().unwrap(), "--sender-pub", alice_pub.to_str().unwrap(), "--receiver-pub", bob_pub.to_str().unwrap(), "--message-file", t.path("m.txt").to_str().unwrap(), "--passphrase-fd", "0"], Some(b"correct horse battery\n"));
    assert_eq!(code, 0, "{err}");
    let msg_out = t.path("leak.txt");
    let (code, stdout, _) = run(&["extract", "--input", out.to_str().unwrap(), "--key", alice.to_str().unwrap(), "--out", msg_out.to_str().unwrap(), "--passphrase-fd", "0"], Some(b"wrong passphrase\n"));
    assert_eq!(code, 3);
    assert!(stdout.is_empty());
    assert!(!msg_out.exists());
    // Plain image: no bootstrap -> recovery failure.
    let (code, _, _) = run(&["extract", "--input", src.to_str().unwrap(), "--key", alice.to_str().unwrap(), "--passphrase-fd", "0"], Some(b"correct horse battery\n"));
    assert_eq!(code, 2);
    // Damaged carrier: the signal is destroyed by strong noise. Recovery must
    // fail cleanly (exit 2 or 3) with no output at all -- never partial text.
    let mut bytes = fs::read(&out).unwrap();
    corrupt_pixels(&mut bytes, 40.0);
    fs::write(t.path("damaged.jpg"), &bytes).unwrap();
    let (code, stdout, _) = run(&["extract", "--input", t.path("damaged.jpg").to_str().unwrap(), "--key", alice.to_str().unwrap(), "--passphrase-fd", "0"], Some(b"correct horse battery\n"));
    assert_ne!(code, 0, "a destroyed carrier must not decode");
    assert!(code == 2 || code == 3, "unexpected exit code {code}");
    assert!(stdout.is_empty());
}

/// Decode, add Gaussian noise of `sigma` to every pixel and re-encode: the
/// chip lattice is destroyed while the file stays a valid JPEG.
fn corrupt_pixels(jpeg: &mut Vec<u8>, sigma: f32) {
    let car = cryptwell::jpeg_signal::decode_source(jpeg).unwrap();
    let mut car = cryptwell::jpeg_signal::Carrier { w: car.w, h: car.h, bw: car.bw, bh: car.bh, y: car.y.clone(), cb: car.cb.clone(), cr: car.cr.clone() };
    let mut state = 0x2545_F491_4F6C_DD1Du64;
    for v in car.y.iter_mut() {
        for _ in 0..4 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
        }
        let u = ((state >> 11) as f32 + 1.0) / ((1u64 << 53) as f32 + 2.0);
        let v2 = ((state >> 40) as f32 + 1.0) / ((1u64 << 24) as f32 + 2.0);
        let g = (-2.0 * u.ln()).sqrt() * (2.0 * std::f32::consts::PI * v2).cos();
        *v = (*v + sigma * g).clamp(0.0, 255.0);
    }
    *jpeg = cryptwell::jpeg_signal::encode_jpeg(&car, 90).unwrap();
}

#[test]
fn png_input_and_stdin_passphrase_without_tty() {
    let t = Tmp::new("png");
    let (alice, alice_pub, bob, bob_pub) = setup(&t);
    let src = t.path("src.png");
    let (w, h) = (768u32, 768u32);
    let img = image::RgbImage::from_fn(w, h, |x, y| image::Rgb([(x * 255 / w) as u8, (y * 255 / h) as u8, ((x + y) % 256) as u8]));
    img.save(&src).unwrap();
    fs::write(t.path("m.txt"), "png carrier note").unwrap();
    let out = t.path("carrier.jpg");
    // No --passphrase-fd: the passphrase comes from stdin because there is no terminal.
    let (code, _, err) = run(&["embed", "--input", src.to_str().unwrap(), "--output", out.to_str().unwrap(), "--sender-pub", alice_pub.to_str().unwrap(), "--receiver-pub", bob_pub.to_str().unwrap(), "--message-file", t.path("m.txt").to_str().unwrap()], Some(b"correct horse battery\n"));
    assert_eq!(code, 0, "{err}");
    let (code, stdout, err) = run(&["extract", "--input", out.to_str().unwrap(), "--key", bob.to_str().unwrap()], Some(b"correct horse battery\n"));
    assert_eq!(code, 0, "{err}");
    assert_eq!(stdout, "png carrier note");
}

#[test]
fn rotated_and_cropped_carriers_recover() {
    let t = Tmp::new("geometry");
    let (alice, alice_pub, bob, bob_pub) = setup(&t);
    let src = t.path("src.jpg");
    source_image(&src, 768, 768);
    fs::write(t.path("m.txt"), "geometry note ✓").unwrap();
    let out = t.path("carrier.jpg");
    let (code, _, err) = run(&["embed", "--input", src.to_str().unwrap(), "--output", out.to_str().unwrap(), "--sender-pub", alice_pub.to_str().unwrap(), "--receiver-pub", bob_pub.to_str().unwrap(), "--message-file", t.path("m.txt").to_str().unwrap(), "--passphrase-fd", "0"], Some(b"correct horse battery\n"));
    assert_eq!(code, 0, "{err}");
    let bytes = fs::read(&out).unwrap();
    let car = cryptwell::jpeg_signal::decode_source(&bytes).unwrap();
    for o in 1..8u8 {
        let (y, w, h) = cryptwell::jpeg_signal::orient(&car.y, car.w, car.h, o);
        let rotated = cryptwell::jpeg_signal::encode_jpeg(&cryptwell::jpeg_signal::Carrier { w, h, bw: w / 8, bh: h / 8, y, cb: vec![128.0; w * h], cr: vec![128.0; w * h] }, 92).unwrap();
        let path = t.path(&format!("rot{o}.jpg"));
        fs::write(&path, &rotated).unwrap();
        let (code, stdout, err) = run(&["extract", "--input", path.to_str().unwrap(), "--key", bob.to_str().unwrap(), "--passphrase-fd", "0"], Some(b"correct horse battery\n"));
        assert_eq!(code, 0, "orientation {o}: {err}");
        assert_eq!(stdout, "geometry note ✓");
    }
    // Crop whole blocks off the top-left (sub-block crops are a documented limit).
    for (cx, cy) in [(8usize, 8usize), (16, 8)] {
        let (cw, ch) = (car.w - cx, car.h - cy);
        let mut y = vec![0f32; cw * ch];
        for yy in 0..ch {
            for xx in 0..cw {
                y[yy * cw + xx] = car.y[(yy + cy) * car.w + xx + cx];
            }
        }
        let cropped = cryptwell::jpeg_signal::encode_jpeg(&cryptwell::jpeg_signal::Carrier { w: cw, h: ch, bw: cw / 8, bh: ch / 8, y, cb: vec![128.0; cw * ch], cr: vec![128.0; cw * ch] }, 92).unwrap();
        let path = t.path(&format!("crop{cx}.jpg"));
        fs::write(&path, &cropped).unwrap();
        let (code, stdout, err) = run(&["extract", "--input", path.to_str().unwrap(), "--key", bob.to_str().unwrap(), "--passphrase-fd", "0"], Some(b"correct horse battery\n"));
        assert_eq!(code, 0, "crop {cx}: {err}");
        assert_eq!(stdout, "geometry note ✓");
    }
}

#[test]
fn capacity_refused_before_output() {
    let t = Tmp::new("capacity");
    let (_, alice_pub, _, bob_pub) = setup(&t);
    let src = t.path("src.jpg");
    source_image(&src, 300, 300);
    fs::write(t.path("m.txt"), "hello").unwrap();
    let out = t.path("carrier.jpg");
    let (code, _, err) = run(&["embed", "--input", src.to_str().unwrap(), "--output", out.to_str().unwrap(), "--sender-pub", alice_pub.to_str().unwrap(), "--receiver-pub", bob_pub.to_str().unwrap(), "--message-file", t.path("m.txt").to_str().unwrap(), "--passphrase-fd", "0"], Some(b"correct horse battery\n"));
    assert_eq!(code, 4, "{err}");
    assert!(!out.exists());
}

#[test]
fn inspect_reports_capacity_without_plaintext() {
    let t = Tmp::new("inspect");
    let (_, alice_pub, _, bob_pub) = setup(&t);
    let src = t.path("src.jpg");
    source_image(&src, 800, 600);
    let (code, out, err) = run(&["inspect", "--input", src.to_str().unwrap()], None);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("800x600"));
    assert!(out.contains("capacity (balanced)"));
    assert!(out.contains("not detected"));
    fs::write(t.path("m.txt"), "top-secret-plaintext-marker").unwrap();
    let out_img = t.path("c.jpg");
    let (code, _, err) = run(&["embed", "--input", src.to_str().unwrap(), "--output", out_img.to_str().unwrap(), "--sender-pub", alice_pub.to_str().unwrap(), "--receiver-pub", bob_pub.to_str().unwrap(), "--message-file", t.path("m.txt").to_str().unwrap(), "--passphrase-fd", "0"], Some(b"correct horse battery\n"));
    assert_eq!(code, 0, "{err}");
    let (code, out, _) = run(&["inspect", "--input", out_img.to_str().unwrap()], None);
    assert_eq!(code, 0);
    assert!(out.contains("bootstrap: present"));
    assert!(!out.contains("top-secret"));
}
