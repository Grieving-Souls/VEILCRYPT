#!/usr/bin/env python3
"""Named JPEG transformations for Cryptwell recovery measurements.

Uses Pillow / libjpeg-turbo, an encoder independent of the Rust reference codec.
Usage: transform.py <in.jpg> <out.jpg> <op> [args]
  recompress <quality>            re-encode with libjpeg-turbo at quality
  recompress-n <quality> <n>      re-encode n times in sequence
  resize <percent>                bilinear resize to percent of each dimension
  crop <percent>                  keep the top-left percent crop
  quality-strip <quality>         recompress with chroma 4:2:0 and optimized Huffman tables
"""
import sys
from PIL import Image


def main() -> int:
    if len(sys.argv) < 4:
        print(__doc__, file=sys.stderr)
        return 2
    src, dst, op = sys.argv[1], sys.argv[2], sys.argv[3]
    args = sys.argv[4:]
    img = Image.open(src)
    img.load()
    if img.mode != "RGB":
        img = img.convert("RGB")
    if op == "recompress":
        img.save(dst, "JPEG", quality=int(args[0]))
    elif op == "recompress-n":
        q, n = int(args[0]), int(args[1])
        cur = img
        for _ in range(n):
            cur.save(dst, "JPEG", quality=q)
            cur = Image.open(dst)
            cur.load()
    elif op == "resize":
        p = int(args[0]) / 100.0
        img.resize((max(1, int(img.width * p)), max(1, int(img.height * p))), Image.BILINEAR).save(dst, "JPEG", quality=90)
    elif op == "crop":
        p = int(args[0]) / 100.0
        img.crop((0, 0, int(img.width * p), int(img.height * p))).save(dst, "JPEG", quality=90)
    elif op == "quality-strip":
        img.save(dst, "JPEG", quality=int(args[0]), optimize=True, subsampling=2)
    else:
        print(f"unknown op {op}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
