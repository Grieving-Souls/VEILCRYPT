# Cryptwell recovery measurements

Reference implementation cryptwell 0.1.0 (Rust, release profile). Date: 2026-12-29.

## Method

* Fixture: 259-byte UTF-8 note (English, Japanese, Russian, emoji ZWJ sequence, Greek check mark); 133 bytes after DEFLATE, so the frame is 2 507 bytes (2 366 bytes of envelope overhead + 133 + 8).
* Corpus: synthetic images encoded once with the reference encoder at quality 92 (photo = sky/ground with noise, gradient, texture, flat). Sizes 640x640, 1024x1024, 1920x1080.
* Transformations are applied by **Pillow 11.3.0 / libjpeg-turbo 6.2** (`scripts/transform.py`), an encoder independent of the Rust codec.
* Recovery means the exact fixture bytes were returned after AEAD verification. Every non-recovery was a clean failure (exit 2 or 3), never partial plaintext.
* PSNR is luma PSNR between the decoded source and the decoded carrier (includes the quality-95 re-encode).

## Results per transformation (5 images x 2 profiles)

| transformation | balanced recovered | robust recovered |
|---|---|---|
| none (embedded file) | 5/5 | 4/4* |
| libjpeg q95 | 5/5 | 4/4* |
| libjpeg q85 | 5/5 | 4/4* |
| libjpeg q75 | 5/5 | 4/4* |
| libjpeg q60 | 5/5 | 4/4* |
| libjpeg q50 | 5/5 | 4/4* |
| libjpeg q40 | 5/5 | 4/4* |
| libjpeg q30 | 0/5 | 5/4* |
| libjpeg q75 twice | 5/5 | 4/4* |
| libjpeg q75 three times | 5/5 | 4/4* |
| libjpeg q50 three times | 5/5 | 4/4* |
| q75, optimized Huffman + 4:2:0 | 5/5 | 4/4* |
| bilinear resize 50% (q90) | 0/5 | 0/4* |
| top-left 75% crop (q90) | 0/5 | 0/4* |

\* The 640x640 image cannot carry the minimum envelope at the robust profile; `embed` refused it (exit 4) before writing any output, so it has no robust rows.

## Per-image detail

| image | profile | PSNR dB | embedded KiB | source KiB | capacity balanced (compressed bytes) | capacity robust |
|---|---|---|---|---|---|---|
| photo (1024x1024) | balanced | 34.70 | 499.3 | 363.0 | 6603 | 2019 |
| photo (1024x1024) | robust | 28.68 | 533.9 | 363.0 | 6603 | 2019 |
| gradient (1024x1024) | balanced | 35.10 | 345.1 | 232.9 | 6603 | 2019 |
| gradient (1024x1024) | robust | 28.77 | 390.5 | 232.9 | 6603 | 2019 |
| texture (1024x1024) | balanced | 35.13 | 839.5 | 638.5 | 6603 | 2019 |
| texture (1024x1024) | robust | 28.82 | 879.6 | 638.5 | 6603 | 2019 |
| photo-hd (1920x1080) | balanced | 37.19 | 968.4 | 715.8 | 15580 | 6603 |
| photo-hd (1920x1080) | robust | 31.53 | 1002.3 | 715.8 | 15580 | 6603 |
| photo-small (640x640) | balanced | 30.94 | 207.3 | 143.1 | 1064 | 0 |

## Runtime and memory

1920x1080 carrier, balanced profile, 2-core Xeon sandbox: embed 0.22 s, extract 0.24 s, peak RSS 87 MiB (dominated by the 64 MiB Argon2id workspace). 1024x1024: embed ≈0.16 s, extract ≈0.21 s.

## Advertised claims

* **balanced**: exact recovery after libjpeg-turbo recompression at quality 40–95, including three successive recompressions at q50 and optimized-Huffman/4:2:0 output, on every tested image. Fails at q30.
* **robust**: exact recovery after recompression at quality 30–95 on every image large enough to carry the envelope (≥ ~770x770).
* Resizing and cropping are **not** covered: recovery failed in all tested cases (the public bootstrap is tied to the block grid). Filters, screenshots, and platform-specific processing are untested.
* Capacity is limited by the 2 366-byte envelope overhead (two 1 088-byte ML-KEM ciphertexts). Minimum carrier for the shortest message: ≈560x560 (balanced) or ≈770x770 (robust).
* Quality trade-off: balanced ≈ 31–37 dB luma PSNR, robust ≈ 29–32 dB. The signal is detectable; it is not invisible.

Raw data: `docs/measurements.json`. Reproduce with `cargo run --release --example measure -- /tmp/cw-measure docs/measurements.json`.
