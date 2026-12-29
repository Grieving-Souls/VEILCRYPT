#!/usr/bin/env python3
"""Generate the independent carrier corpus for Cryptwell stress tests.

Usage: python3 -I make_corpus.py <out_dir> [size]

Every image is written as a baseline JPEG (libjpeg-turbo via Pillow, q92) so the
source is a realistic photograph-like input rather than a raw buffer.
"""
import math
import os
import random
import sys

from PIL import Image, ImageDraw, ImageFilter, ImageFont


def lcg(seed):
    s = seed
    while True:
        s = (s * 6364136223846793005 + 1442695040888963407) & (2**64 - 1)
        yield s >> 33


def photo(w, h):
    """Sky / hills / ground with texture and a sun: saturated + textured + flat areas."""
    rnd = random.Random(7)
    img = Image.new("RGB", (w, h))
    px = img.load()
    for y in range(h):
        fy = y / h
        for x in range(w):
            fx = x / w
            if fy < 0.55:
                t = fy / 0.55
                r = int(90 + 125 * t)
                g = int(160 + 60 * t)
                b = int(250 - 10 * t)
                n = rnd.randint(-3, 3)
            elif fy < 0.75:
                t = (fy - 0.55) / 0.2
                ridge = 0.08 * math.sin(fx * 9.0) + 0.04 * math.sin(fx * 23.0 + 1.0)
                if fy < 0.55 + ridge:
                    r, g, b = int(60 + 40 * t), int(110 - 30 * t), int(50 + 20 * t)
                else:
                    r, g, b = int(70 + 60 * t), int(100 + 50 * t), int(40 + 30 * t)
                n = rnd.randint(-6, 6)
            else:
                t = (fy - 0.75) / 0.25
                r, g, b = int(90 + 50 * t), int(80 + 40 * t), int(50 + 30 * t)
                n = rnd.randint(-10, 10)
            px[x, y] = (max(0, min(255, r + n)), max(0, min(255, g + n)), max(0, min(255, b + n)))
    d = ImageDraw.Draw(img)
    d.ellipse([w * 0.72, h * 0.10, w * 0.80, h * 0.18], fill=(255, 250, 220))
    return img


def sky(w, h):
    """Saturated blue sky with a near-white cloud: large clipped regions."""
    img = Image.new("RGB", (w, h))
    px = img.load()
    for y in range(h):
        t = y / h
        for x in range(w):
            px[x, y] = (int(120 + 60 * t), int(180 + 40 * t), 255)
    cloud = Image.new("L", (w, h), 0)
    d = ImageDraw.Draw(cloud)
    for i in range(12):
        cx = random.Random(100 + i).randint(0, w)
        cy = random.Random(200 + i).randint(int(h * 0.1), int(h * 0.6))
        rr = random.Random(300 + i).randint(w // 12, w // 5)
        d.ellipse([cx - rr, cy - rr // 2, cx + rr, cy + rr // 2], fill=255)
    cloud = cloud.filter(ImageFilter.GaussianBlur(w // 60))
    white = Image.new("RGB", (w, h), (250, 250, 252))
    return Image.composite(white, img, cloud)


def document(w, h):
    """Black text on white: the classic screenshot / scan carrier."""
    img = Image.new("RGB", (w, h), (255, 255, 255))
    d = ImageDraw.Draw(img)
    try:
        font = ImageFont.truetype("DejaVuSans.ttf", max(12, h // 38))
        bold = ImageFont.truetype("DejaVuSans-Bold.ttf", max(14, h // 30))
    except OSError:
        font = ImageFont.load_default()
        bold = font
    y = h // 30
    lines = [
        ("QUARTERLY REPORT", bold),
        ("The quick brown fox jumps over the lazy dog.", font),
        ("Pack my box with five dozen liquor jugs.", font),
        ("Sphinx of black quartz, judge my vow.", font),
        ("", font),
        ("1. Introduction", bold),
        ("Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do", font),
        ("eiusmod tempor incididunt ut labore et dolore magna aliqua.", font),
        ("Ut enim ad minim veniam, quis nostrud exercitation ullamco", font),
        ("laboris nisi ut aliquip ex ea commodo consequat.", font),
        ("", font),
        ("2. Measurements", bold),
        ("+----+-------+----------+-----+", font),
        ("| id | value | sigma    | ok? |", font),
        ("+----+-------+----------+-----+", font),
        ("|  1 | 12.30 | 0.001    | yes |", font),
        ("|  2 |  7.77 | 0.002    | yes |", font),
        ("|  3 | 99.99 | 1.200    | no  |", font),
        ("+----+-------+----------+-----+", font),
        ("", font),
        ("3. Conclusion", bold),
        ("Duis aute irure dolor in reprehenderit in voluptate velit", font),
        ("esse cillum dolore eu fugiat nulla pariatur.", font),
    ]
    for _ in range(3):
        for text, f in lines:
            d.text((w // 20, y), text, fill=(0, 0, 0), font=f)
            y += int(h // 32)
    return img


def flat(w, h):
    """Uniform gray with a faint vignette."""
    img = Image.new("RGB", (w, h), (128, 128, 128))
    px = img.load()
    for y in range(h):
        for x in range(w):
            v = 128 + int(6 * (1 - math.hypot((x - w / 2) / (w / 2), (y - h / 2) / (h / 2))))
            px[x, y] = (v, v, v)
    return img


def noise(w, h):
    """White noise: worst case for the JPEG encoder and file size."""
    g = lcg(0x1234_5678)
    img = Image.new("RGB", (w, h))
    px = img.load()
    for y in range(h):
        for x in range(w):
            r = next(g) & 255
            gg = next(g) & 255
            b = next(g) & 255
            px[x, y] = (r, gg, b)
    return img


def dark(w, h):
    """Night scene: most pixels near black."""
    rnd = random.Random(11)
    img = Image.new("RGB", (w, h), (8, 8, 12))
    px = img.load()
    for y in range(h):
        for x in range(w):
            n = rnd.randint(0, 14)
            px[x, y] = (8 + n, 8 + n, 14 + n)
    d = ImageDraw.Draw(img)
    for i in range(40):
        x, y = rnd.randint(0, w), rnd.randint(0, h)
        d.ellipse([x, y, x + 6, y + 6], fill=(240, 230, 180))
    return img


def screenshot(w, h):
    """UI-like: white panels, colored header, gray bars."""
    img = Image.new("RGB", (w, h), (236, 238, 241))
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, w, h // 10], fill=(30, 90, 200))
    y = h // 8
    for i in range(9):
        d.rectangle([w // 25, y, w - w // 25, y + h // 22], fill=(255, 255, 255))
        d.rectangle([w // 20, y + h // 80, w // 20 + w * 2 // 5, y + h // 22 - h // 80], fill=(200, 205, 212))
        d.rectangle([w // 20 + w * 9 // 20, y + h // 80, w - w // 20, y + h // 22 - h // 80], fill=(225, 228, 232))
        y += h // 8
    return img


KINDS = {
    "photo": photo,
    "sky": sky,
    "document": document,
    "flat": flat,
    "noise": noise,
    "dark": dark,
    "screenshot": screenshot,
}


def main():
    out = sys.argv[1]
    size = int(sys.argv[2]) if len(sys.argv) > 2 else 1024
    os.makedirs(out, exist_ok=True)
    for name, fn in KINDS.items():
        path = os.path.join(out, f"{name}-src.jpg")
        if os.path.exists(path):
            continue
        fn(size, size).save(path, "JPEG", quality=92)
        print(name, os.path.getsize(path))


if __name__ == "__main__":
    main()
