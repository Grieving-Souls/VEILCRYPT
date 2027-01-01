# VeilCrypt measurements

Reference implementation VeilCrypt v1.0.0, the official version 2 release (Rust, release profile). Date: 2026-12-29. Harnesses:
`scripts/vcquality.py` (quality) and `scripts/cwtest.py` (recovery), both Pillow 11.3.0 /
libjpeg-turbo / scikit-image, independent of the Rust codec. Comparisons use cryptwell 0.2.0
rebuilt from its source on the same machine.

## Quality (the goal of 1.0.0)

Eight real photographs (Lorem Picsum, 1024x1024, re-encoded once at quality 95), 64-byte note,
profile `invisible`, default settings (`Δ_base` 48, gate 1 500). PSNR/SSIM are computed on the
BT.601 luma of the decoded RGB against the source; "flat PSNR" restricts the error to the 8x8
blocks that are flat in the source (range ≤ 4 levels) — the regions where 0.2.0 showed its
grain and grey paper.

| photo | texture blocks | PSNR (jpg) | SSIM | flat PSNR | pixels changed | size KiB (jpg) | size KiB (png) |
|---|---|---|---|---|---|---|---|
| photo113 | 41 % | 41.4 | 0.989 | 73.2 | 26 % | 242 → 334 | 1 263 |
| photo23 | 55 % | 40.7 | 0.987 | 71.6 | 35 % | 344 → 420 | 1 760 |
| photo37 | 33 % | 41.4 | 0.983 | 70.5 | 25 % | 189 → 298 | 1 048 |
| photo51 | 24 % | 41.8 | 0.989 | 76.5 | 22 % | 161 → 228 | 770 |
| photo68 | 39 % | 41.1 | 0.980 | 68.2 | 30 % | 270 → 368 | 1 596 |
| photo84 | 44 % | 41.3 | 0.985 | 73.9 | 29 % | 311 → 405 | 1 639 |
| photo11 | 7 % | refused (too smooth at 1024²) | | | | | |
| photo97 | 14 % | refused (too smooth at 1024²) | | | | | |

For comparison, cryptwell 0.2.0 `balanced` on photo113: RGB PSNR 30.7 dB (1.0.0: 40.3 dB), dense
crosshatch grain in every flat region, chroma shifted by more than 8 levels in 23 000 pixels,
file 242 → 362 KiB (1.0.0: 334 KiB). 1.0.0 changes chroma by more than 8 levels in 831 pixels of
one million (JPEG chroma quantization level). On flat synthetic images 0.2.0 grew files up to
11x; 1.0.0 leaves such images untouched and refuses them.

PNG output is lossless: the carrier's pixels are exactly the embedded luma (flat PSNR 74–83 dB,
the residual being YCbCr→RGB rounding of the source's own pixels).

## Dependency on the step (photo113, JPEG)

| `Δ_base` | PSNR | SSIM | survives |
|---|---|---|---|
| 56 | 39.5 | 0.984 | q50, resize 75 % |
| 48 (default) | 41.4 | 0.989 | q50, resize 75 % |
| 40 | 42.3 | 0.992 | q50 |
| 32 | 44.1 | 0.994 | q75 |

## Recovery

Independent harness (`scripts/cwtest.py`, Pillow 11.3.0 / libjpeg-turbo, exact SHA-256 of the
note through the real CLI with the receiver's key). Invisible: six real photographs; strong:
five synthetic images (document, flat, noise, night, screenshot) and two photographs. 23
transformations each. Cases that returned at the 60 s search budget were re-extracted without
CPU contention; none of them recovered, so the numbers below are the plain results.

| transformation | invisible (6 photos) | strong (7 images) |
|---|---|---|
| none, q95, q75, q50 | 6/6 each | 7/7 each (also q35, q30) |
| q75 three times, grayscale q75, PNG round trip | 6/6 each | 7/7 each |
| WebP 80 → JPEG 90 | 0/6 | 7/7 |
| q35 / q20 | 2/6 / 0/6 | 7/7 / 0/7 |
| resize 1024 → 1000 / → 768 / → 512 | 4/6 / 1/6 / 0/6 | – / 6/7 / 0/7 |
| crop 8 px (block-aligned) / 4 px / 51 px | 5/6 / 0/6 / 0/6 | 7/7 / 0/7 / – |
| rotate 90°, flip, pad 8 px | 6/6 each | 7/7 each |
| blur 0.5 px / 1.0 px | 1/6 / 0/6 | 6/7 / 0/7 |
| unsharp mask (150 %) | 0/6 | 0/7 |
| Gaussian noise σ = 3 | 6/6 | 7/7 |
| **all 23** | **79/138 (57 %)** | **117/154 (76 %)** |

**Rating of the `invisible` profile.** Reliable: recompression to JPEG quality 50 and above,
PNG and grayscale round trips, rotation, flips, padding, mild noise. Marginal (depends on the
carrier): quality 35, small resizes, 75 % resizing, block-aligned crops, 0.5 px blur. Not
recovered: WebP transcoding, quality 20 and below, 50 % resizing, crops that are not a multiple
of 8 pixels, blur of 1 px or more, sharpening. Every failure is a clean exit 2 without output.

**Rating of the `strong` profile.** Recompression to quality 30, transcoding, 75 % resizing,
0.5 px blur, crops by whole blocks, rotation, flips, padding and noise are recovered; quality
20, 50 % resizing, sub-block crops, 1 px blur and sharpening are not. Compared with 0.2.0
(83–90 % over its 44-transform matrix) the strong profile loses 1 px blur, sharpening and 50 %
resizing: one coded byte now lives in a single block, so a damaged block costs a whole byte.

Full tables: `evidence/stress_table_invisible.md`, `evidence/stress_table_strong.md`.

## Runtime (2-core sandbox, 1024x1024)

embed 0.3–1.0 s (planning probes several code rates; Argon2id dominates) · extract of an intact
carrier 0.2–0.3 s · rotation 2–6 s · resized carrier 18–40 s when recovered · unrecoverable
images return after the 60 s search budget.
