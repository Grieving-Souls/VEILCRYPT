#!/usr/bin/env python3
"""Independent stress harness for Cryptwell carriers.

Usage:
  python3 -I cwtest.py --bin <cryptwell> --work <dir> --out <results.json>
                        [--corpus <dir>] [--images a,b,c] [--profiles balanced,robust]
                        [--transforms t1,t2 | --group recompress|geometry|filter|all]
                        [--message <file>] [--jobs 2]

Every case runs the real CLI: embed once per (image, profile), apply one Pillow
transformation with an independent codec (libjpeg-turbo), extract through the
CLI with the receiver key, and require the exact SHA-256 of the note.
"""
import argparse
import concurrent.futures
import hashlib
import io
import json
import os
import random
import subprocess
import sys
import time

from PIL import Image, ImageFilter, ImageEnhance

PASSPHRASE = b"correct horse battery staple\n"


# ---------------------------------------------------------------- transforms
def save_jpeg(img, quality, **kw):
    """Encode with libjpeg-turbo; return the exact encoded bytes."""
    buf = io.BytesIO()
    img.save(buf, "JPEG", quality=quality, **kw)
    return buf.getvalue()


def _decode(data):
    return Image.open(io.BytesIO(data))


def add_noise(img, sigma, seed=5):
    rnd = random.Random(seed)
    px = img.load()
    w, h = img.size
    out = img.copy()
    op = out.load()
    for y in range(h):
        for x in range(w):
            r, g, b = px[x, y]
            n = [int(rnd.gauss(0, sigma)) for _ in range(3)]
            op[x, y] = (max(0, min(255, r + n[0])), max(0, min(255, g + n[1])), max(0, min(255, b + n[2])))
    return out


TRANSFORMS = {
    # name: (function, group)
    "none": (lambda im: im, "base"),
    "q95": (lambda im: save_jpeg(im, 95), "recompress"),
    "q85": (lambda im: save_jpeg(im, 85), "recompress"),
    "q75": (lambda im: save_jpeg(im, 75), "recompress"),
    "q60": (lambda im: save_jpeg(im, 60), "recompress"),
    "q50": (lambda im: save_jpeg(im, 50), "recompress"),
    "q40": (lambda im: save_jpeg(im, 40), "recompress"),
    "q35": (lambda im: save_jpeg(im, 35), "recompress"),
    "q30": (lambda im: save_jpeg(im, 30), "recompress"),
    "q25": (lambda im: save_jpeg(im, 25), "recompress"),
    "q20": (lambda im: save_jpeg(im, 20), "recompress"),
    "q10": (lambda im: save_jpeg(im, 10), "recompress"),
    "q75x3": (lambda im: save_jpeg(_decode(save_jpeg(_decode(save_jpeg(im, 75)), 75)), 75), "recompress"),
    "q75_444": (lambda im: save_jpeg(im, 75, subsampling=0), "recompress"),
    "q75_prog": (lambda im: save_jpeg(im, 75, progressive=True), "recompress"),
    "q75_opt": (lambda im: save_jpeg(im, 75, optimize=True), "recompress"),
    "gray_q75": (lambda im: save_jpeg(im.convert("L"), 75), "recompress"),
    "png_roundtrip": (lambda im: _png(im), "recompress"),
    "png_jpeg95": (lambda im: save_jpeg(_decode(_png(im)).convert("RGB"), 95), "recompress"),
    "webp_q80": (lambda im: save_jpeg(_decode(_webp(im, 80)).convert("RGB"), 90), "recompress"),
    "webp_q50": (lambda im: save_jpeg(_decode(_webp(im, 50)).convert("RGB"), 90), "recompress"),
    "q75_then_q95": (lambda im: save_jpeg(_decode(save_jpeg(im, 75)), 95), "recompress"),
    "resize_1000": (lambda im: save_jpeg(im.resize((1000, 1000), Image.LANCZOS), 90), "geometry"),
    "resize_99": (lambda im: save_jpeg(im.resize((1014, 1014), Image.LANCZOS), 90), "geometry"),
    "resize_75": (lambda im: save_jpeg(im.resize((768, 768), Image.LANCZOS), 90), "geometry"),
    "resize_50": (lambda im: save_jpeg(im.resize((512, 512), Image.LANCZOS), 90), "geometry"),
    "resize_150": (lambda im: save_jpeg(im.resize((1536, 1536), Image.LANCZOS), 90), "geometry"),
    "resize_identity": (lambda im: save_jpeg(im.resize(im.size, Image.BILINEAR), 90), "geometry"),
    "crop_8": (lambda im: save_jpeg(im.crop((0, 0, im.width - 8, im.height - 8)), 90), "geometry"),
    "crop_1": (lambda im: save_jpeg(im.crop((0, 0, im.width - 1, im.height - 1)), 90), "geometry"),
    "crop_shift4": (lambda im: save_jpeg(im.crop((4, 4, im.width - 4, im.height - 4)), 90), "geometry"),
    "crop_5pct": (lambda im: save_jpeg(im.crop((51, 51, im.width - 51, im.height - 51)), 90), "geometry"),
    "rotate_90": (lambda im: save_jpeg(im.transpose(Image.ROTATE_90), 90), "geometry"),
    "rotate_180": (lambda im: save_jpeg(im.transpose(Image.ROTATE_180), 90), "geometry"),
    "flip_h": (lambda im: save_jpeg(im.transpose(Image.FLIP_LEFT_RIGHT), 90), "geometry"),
    "pad_8": (lambda im: save_jpeg(_pad(im, 8), 90), "geometry"),
    "blur_0.5": (lambda im: save_jpeg(im.filter(ImageFilter.GaussianBlur(0.5)), 90), "filter"),
    "blur_1.0": (lambda im: save_jpeg(im.filter(ImageFilter.GaussianBlur(1.0)), 90), "filter"),
    "blur_1.5": (lambda im: save_jpeg(im.filter(ImageFilter.GaussianBlur(1.5)), 90), "filter"),
    "unsharp": (lambda im: save_jpeg(im.filter(ImageFilter.UnsharpMask(2, 150, 3)), 90), "filter"),
    "brightness_1.05": (lambda im: save_jpeg(ImageEnhance.Brightness(im).enhance(1.05), 90), "filter"),
    "contrast_1.05": (lambda im: save_jpeg(ImageEnhance.Contrast(im).enhance(1.05), 90), "filter"),
    "noise_1": (lambda im: save_jpeg(add_noise(im, 1.0), 90), "filter"),
    "noise_3": (lambda im: save_jpeg(add_noise(im, 3.0), 90), "filter"),
}


def _png(img):
    buf = io.BytesIO()
    img.save(buf, "PNG")
    return buf.getvalue()


def _webp(img, q):
    buf = io.BytesIO()
    img.save(buf, "WEBP", quality=q)
    return buf.getvalue()


def _pad(img, n):
    out = Image.new("RGB", (img.width + 2 * n, img.height + 2 * n), (255, 255, 255))
    out.paste(img, (n, n))
    return out


GROUPS = ["base", "recompress", "geometry", "filter"]


# ---------------------------------------------------------------- helpers
def run(cmd, stdin=b"", timeout=120):
    t0 = time.time()
    try:
        p = subprocess.run(cmd, input=stdin, capture_output=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr.decode("utf-8", "replace"), time.time() - t0
    except subprocess.TimeoutExpired:
        return -9, b"", "timeout", time.time() - t0


def psnr(a, b):
    pa, pb = a.load(), b.load()
    se = 0
    n = a.size[0] * a.size[1]
    for y in range(a.size[1]):
        for x in range(a.size[0]):
            ra, ga, ba = pa[x, y]
            rb, gb, bb = pb[x, y]
            ya = 0.299 * ra + 0.587 * ga + 0.114 * ba
            yb = 0.299 * rb + 0.587 * gb + 0.114 * bb
            d = ya - yb
            se += d * d
    mse = se / n
    return 99.0 if mse == 0 else 10 * __import__("math").log10(255 * 255 / mse)


def classify(code, err):
    if code == 0:
        return "ok"
    low = err.lower()
    for key, label in [
        ("bootstrap", "bootstrap-missing"),
        ("uncorrectable", "uncorrectable"),
        ("authentication", "auth-failed"),
        ("not a decodable", "format-refused"),
        ("capacity", "capacity"),
        ("synchron", "sync-failed"),
        ("no carrier", "no-carrier"),
    ]:
        if key in low:
            return label
    return f"exit{code}"


# ---------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--corpus", default=None)
    ap.add_argument("--images", default=None)
    ap.add_argument("--profiles", default="balanced,robust")
    ap.add_argument("--transforms", default=None)
    ap.add_argument("--group", default="all")
    ap.add_argument("--message", default=None)
    ap.add_argument("--jobs", type=int, default=2)
    ap.add_argument("--extra-embed-args", default="")
    ap.add_argument("--tag", default="")
    a = ap.parse_args()

    work = os.path.abspath(a.work)
    os.makedirs(work, exist_ok=True)
    corpus = a.corpus or os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "stress", "corpus")
    images = a.images.split(",") if a.images else sorted(
        os.path.basename(p)[:-8] for p in os.listdir(corpus) if p.endswith("-src.jpg")
    )
    profiles = a.profiles.split(",")
    if a.transforms:
        transforms = a.transforms.split(",")
    else:
        groups = GROUPS if a.group == "all" else a.group.split(",")
        transforms = [t for t, (_, g) in TRANSFORMS.items() if g in groups]

    if a.message:
        msg = open(a.message, "rb").read()
    else:
        msg = ("Meeting at 18:30 behind the old library. Bring the blue folder.\n"
               "会議は18時30分、古い図書館の裏で。青いフォルダを持ってきてください。\n"
               "Привет, встреча в 18:30 👨‍👩‍👧‍👦🧠 — vérifiez le code ✓\n").encode("utf-8")
    digest = hashlib.sha256(msg).hexdigest()
    msg_path = os.path.join(work, "message.txt")
    with open(msg_path, "wb") as f:
        f.write(msg)

    alice = os.path.join(work, "alice.key")
    bob = os.path.join(work, "bob.key")
    if not os.path.exists(bob):
        for k in (alice, bob):
            c, _, e, _ = run([a.bin, "keygen", "--out", k])
            if c != 0:
                sys.exit(f"keygen failed: {e}")

    extra = a.extra_embed_args.split() if a.extra_embed_args else []
    results = []
    embed_info = {}
    print(f"| image | profile | transform | result | extract ms | PSNR | carrier KiB |")
    print("|---|---|---|---|---|---|---|")
    jobs = []
    for img_name in images:
        src_path = os.path.join(corpus, f"{img_name}-src.jpg")
        for profile in profiles:
            car_path = os.path.join(work, f"{img_name}-{profile}-carrier.jpg")
            cmd = [a.bin, "embed", "--input", src_path, "--output", car_path, "--force",
                   "--sender-pub", alice + ".pub", "--receiver-pub", bob + ".pub",
                   "--message-file", msg_path, "--passphrase-fd", "0", "--profile", profile] + extra
            c, _, e, dt = run(cmd, PASSPHRASE)
            src_im = Image.open(src_path).convert("RGB")
            if c != 0:
                print(f"| {img_name} | {profile} | (embed) | REFUSED {c}: {e.strip()[:60]} | - | - | - |")
                results.append({"image": img_name, "profile": profile, "transform": "(embed)", "result": f"embed-refused-{c}", "error": e.strip()})
                continue
            car_im = Image.open(car_path).convert("RGB")
            info = {
                "embed_ms": int(dt * 1000),
                "psnr": psnr(src_im, car_im),
                "carrier_bytes": os.path.getsize(car_path),
                "source_bytes": os.path.getsize(src_path),
            }
            embed_info[f"{img_name}/{profile}"] = info
            for tname in transforms:
                fn, _ = TRANSFORMS[tname]
                tdir = os.path.join(work, "t", f"{img_name}-{profile}")
                os.makedirs(tdir, exist_ok=True)
                tpath = os.path.join(tdir, f"{tname}.jpg")
                if tname == "none":
                    tpath = car_path
                else:
                    with open(tpath, "wb") as f:
                        f.write(fn(car_im))
                jobs.append((img_name, profile, tname, tpath))

    def do(job):
        img_name, profile, tname, tpath = job
        c, out, e, dt = run([a.bin, "extract", "--input", tpath, "--key", bob, "--passphrase-fd", "0"], PASSPHRASE)
        ok = c == 0 and hashlib.sha256(out).hexdigest() == digest
        return img_name, profile, tname, ("ok" if ok else classify(c, e)), int(dt * 1000), e.strip()[:160]

    with concurrent.futures.ThreadPoolExecutor(max_workers=a.jobs) as ex:
        for img_name, profile, tname, res, ms, err in ex.map(do, jobs):
            info = embed_info[f"{img_name}/{profile}"]
            print(f"| {img_name} | {profile} | {tname} | {res} | {ms} | {info['psnr']:.1f} | {info['carrier_bytes']/1024:.0f} |")
            results.append({"image": img_name, "profile": profile, "transform": tname, "result": res,
                            "extract_ms": ms, "error": err if res != "ok" else "", **info})

    # summary
    summary = {}
    for r in results:
        if r["transform"] == "(embed)":
            continue
        g = TRANSFORMS[r["transform"]][1]
        for key in (f"{r['profile']}/{g}", f"{r['profile']}/all"):
            s = summary.setdefault(key, [0, 0])
            s[1] += 1
            s[0] += r["result"] == "ok"
    print()
    print("| profile/group | recovered |")
    print("|---|---|")
    for k in sorted(summary):
        ok, n = summary[k]
        print(f"| {k} | {ok}/{n} ({100*ok/n:.0f}%) |")
    with open(a.out, "w") as f:
        json.dump({"tag": a.tag, "message_bytes": len(msg), "results": results, "summary": summary,
                   "embed_info": embed_info}, f, indent=1)
    print(f"\nwrote {a.out}")




if __name__ == "__main__":
    main()
