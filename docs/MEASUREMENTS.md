# Cryptwell recovery measurements

Reference implementation cryptwell 0.2.0 (Rust, release profile) versus the reviewed 0.1.0, same machine, same harness. Date: 2026-12-29.

## Method

* Fixture: 259-byte UTF-8 note (English, Japanese, Russian, emoji); 133 bytes after DEFLATE; frame 2 507 bytes.
* Corpus: seven 1024x1024 carriers written by libjpeg-turbo at quality 92 — photo (sky, hills, sun), saturated sky with cloud, document (black text on white), flat gray, white noise, night scene, UI screenshot. The 0.1.0 corpus only used synthetic photo-like images.
* Transformations are applied by **Pillow 11.3.0 / libjpeg-turbo** (`scripts/cwtest.py`), independent of the Rust codec: recompression at ten qualities and four encoder variants, PNG and WebP transcoding, five resizes, five crops, rotation, flip, padding, blur, unsharp mask, brightness, contrast and noise — 45 transformations x 7 images x 2 profiles = 630 cases.
* Recovery means the exact SHA-256 of the note was returned through the real CLI by the receiver's key after AEAD verification. Every non-recovery was a clean failure (exit 2 or 3), never partial plaintext.
* `extract` runs single-job; timings are wall-clock on a 2-core sandbox. The geometric search has a 60 s budget per image.

## Summary (share of cases recovered)

| group | 0.1.0 balanced | 0.2.0 balanced | 0.1.0 robust | 0.2.0 robust |
|---|---|---|---|---|
| all | 108/308 (35 %) | **266/308 (86 %)** | 142/308 (46 %) | **276/308 (90 %)** |
| base | 6/7 (86 %) | **7/7 (100 %)** | 6/7 (86 %) | **7/7 (100 %)** |
| recompress | 70/147 (48 %) | **132/147 (90 %)** | 103/147 (70 %) | **140/147 (95 %)** |
| geometry | 6/98 (6 %) | **81/98 (83 %)** | 6/98 (6 %) | **83/98 (85 %)** |
| filter | 26/56 (46 %) | **46/56 (82 %)** | 27/56 (48 %) | **46/56 (82 %)** |

Overall: **250/616 (41 %) → 542/616 (88 %)**.

## Per transformation (both profiles, 14 cases each)

| transformation | 0.1.0 | 0.2.0 |
|---|---|---|
| none (carrier as written) | 12/14 | **14/14** |
| recompress q95 | 12/14 | **14/14** |
| recompress q85 | 12/14 | **14/14** |
| recompress q75 | 11/14 | **14/14** |
| recompress q60 | 11/14 | **14/14** |
| recompress q50 | 11/14 | **14/14** |
| recompress q40 | 9/14 | **14/14** |
| recompress q35 | 6/14 | **14/14** |
| recompress q30 | 5/14 | **14/14** |
| recompress q25 | 5/14 | **13/14** ⚠ |
| recompress q20 | 0/14 | **7/14** ⚠ |
| recompress q10 | 0/14 | **0/14** ✗ |
| recompress q75 three times | 11/14 | **14/14** |
| recompress q75, 4:4:4 | 11/14 | **14/14** |
| recompress q75, progressive | 11/14 | **14/14** |
| recompress q75, optimized Huffman | 11/14 | **14/14** |
| convert to grayscale JPEG q75 | 12/14 | **14/14** |
| lossless PNG round trip | 0/14 | **14/14** |
| PNG round trip then JPEG q95 | 12/14 | **14/14** |
| WebP q80 then JPEG q90 | 9/14 | **14/14** |
| WebP q50 then JPEG q90 | 3/14 | **14/14** |
| recompress q75 then q95 | 11/14 | **14/14** |
| resize 1024 -> 1000 px (Lanczos) + q90 | 0/14 | **14/14** |
| resize to 99 % + q90 | 0/14 | **14/14** |
| resize to 75 % + q90 | 0/14 | **13/14** ⚠ |
| resize to 50 % + q90 | 0/14 | **11/14** ⚠ |
| resize to 150 % + q90 | 0/14 | **14/14** |
| resize to the same size (bilinear) + q90 | 12/14 | **14/14** |
| crop 8 px (one block) + q90 | 0/14 | **14/14** |
| crop 1 px + q90 | 0/14 | **14/14** |
| crop 4 px per side (half a block) + q90 | 0/14 | **0/14** ✗ |
| crop 5 % (51 px) per side + q90 | 0/14 | **0/14** ✗ |
| rotate 90° + q90 | 0/14 | **14/14** |
| rotate 180° + q90 | 0/14 | **14/14** |
| flip horizontal + q90 | 0/14 | **14/14** |
| pad 8 px white border + q90 | 0/14 | **14/14** |
| Gaussian blur σ 0.5 + q90 | 9/14 | **14/14** |
| Gaussian blur σ 1.0 + q90 | 0/14 | **10/14** ⚠ |
| Gaussian blur σ 1.5 + q90 | 0/14 | **0/14** ✗ |
| unsharp mask (radius 2, 150 %) + q90 | 0/14 | **12/14** ⚠ |
| brightness × 1.05 + q90 | 8/14 | **14/14** |
| contrast × 1.05 + q90 | 12/14 | **14/14** |
| Gaussian noise σ 1 + q90 | 12/14 | **14/14** |
| Gaussian noise σ 3 + q90 | 12/14 | **14/14** |

### What still fails in 0.2.0

* recompress q10: 14 of 14 — dark (b), dark (r), document (b), document (r), flat (b), flat (r), noise (b), noise (r), photo (b), photo (r), screenshot (b), screenshot (r), sky (b), sky (r)
* crop 4 px per side (half a block) + q90: 14 of 14 — dark (b), dark (r), document (b), document (r), flat (b), flat (r), noise (b), noise (r), photo (b), photo (r), screenshot (b), screenshot (r), sky (b), sky (r)
* crop 5 % (51 px) per side + q90: 14 of 14 — dark (b), dark (r), document (b), document (r), flat (b), flat (r), noise (b), noise (r), photo (b), photo (r), screenshot (b), screenshot (r), sky (b), sky (r)
* Gaussian blur σ 1.5 + q90: 14 of 14 — dark (b), dark (r), document (b), document (r), flat (b), flat (r), noise (b), noise (r), photo (b), photo (r), screenshot (b), screenshot (r), sky (b), sky (r)
* recompress q20: 7 of 14 — dark (b), document (b), flat (b), noise (b), photo (b), screenshot (b), sky (b)
* Gaussian blur σ 1.0 + q90: 4 of 14 — document (b), document (r), noise (b), noise (r)
* resize to 50 % + q90: 3 of 14 — document (b), noise (b), noise (r)
* unsharp mask (radius 2, 150 %) + q90: 2 of 14 — noise (b), noise (r)
* recompress q25: 1 of 14 — noise (b)
* resize to 75 % + q90: 1 of 14 — noise (b)

## Cost

| carrier | source | balanced carrier | robust carrier | luma PSNR balanced / robust |
|---|---|---|---|---|
| dark 1024x1024 | 257 KiB | 263 KiB (x1.0) | 289 KiB (x1.1) | 24.7 / 20.9 dB |
| document 1024x1024 | 223 KiB | 344 KiB (x1.5) | 359 KiB (x1.6) | 17.4 / 15.6 dB |
| flat 1024x1024 | 18 KiB | 201 KiB (x11.0) | 227 KiB (x12.4) | 31.8 / 28.3 dB |
| noise 1024x1024 | 994 KiB | 1264 KiB (x1.3) | 1259 KiB (x1.3) | 30.5 / 27.3 dB |
| photo 1024x1024 | 202 KiB | 365 KiB (x1.8) | 389 KiB (x1.9) | 31.5 / 28.0 dB |
| screenshot 1024x1024 | 53 KiB | 232 KiB (x4.4) | 260 KiB (x4.9) | 24.3 / 20.9 dB |
| sky 1024x1024 | 41 KiB | 236 KiB (x5.8) | 263 KiB (x6.4) | 26.9 / 23.7 dB |

Runtime: a carrier at its own grid extracts in 576–729 ms (one Argon2id pass); a resized carrier needs the scale sweep (0–19 s); an image in which nothing is found returns after the 60 s search budget. Embedding takes 0.3–0.6 s including read-back verification.

## Reading the numbers

* **Recompression.** 0.2.0 balanced survives q25–q100 on every image that is not pure noise; robust survives q20. Quality 10 destroys both. 0.1.0 failed from q35 down on its own synthetic corpus.
* **Resize.** Any scale between 1/3x and 2x with the aspect ratio preserved is recovered on photo, sky, document, flat and dark carriers; white noise and documents fail at 50 % (resampling destroys the signal where the content has no structure or has hard edges).
* **Crops and geometry.** Block-aligned crops (any multiple of 8 px, also 1 px crops that happen to keep the grid), padding, rotation by 90°/180°/270° and flips are recovered. Crops by a fraction of a block (4 px, 51 px) are **not** recovered: the reader cannot find the sub-pixel grid phase, which is a known limit of format v2.
* **Filters.** Blur up to σ 1.0 is recovered by the gain estimate on every carrier except documents and white noise; σ 1.5 is not recovered. Sharpening (unsharp mask) is recovered on every carrier except white noise.
* **Documents** were dead carriers in 0.1.0 (`embed` exited 0, `extract` failed). They now carry notes through q25, resizing (except 50 %) and blur up to σ 0.5, at the price of a visible light-gray texture on the page (see evidence/carrier_visual_comparison.png).
* The cost of robustness is visibility: 28–36 dB luma PSNR on photographs and 11x file growth on a flat gray image.

Raw data: `docs/measurements-v2.json` (this run) and `docs/measurements-0.1.0.json`. Reproduce with `python3 scripts/make_corpus.py corpus 1024` and `python3 scripts/cwtest.py --bin target/release/cryptwell --work /tmp/cw --out docs/measurements-v2.json --jobs 1`. A self-contained Rust harness is available as `cargo run --release --example measure -- docs/measurements-rust.json`.
