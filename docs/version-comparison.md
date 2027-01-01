# VeilCrypt release comparison

This compares the historical Cryptwell 0.2.0 release with VeilCrypt 1.0.0. Measurements below
come from the photo113 comparison documented in [MEASUREMENTS.md](MEASUREMENTS.md). They describe
that image and setup; they are not guarantees for every carrier or transformation.

| Area | Cryptwell 0.2.0 | VeilCrypt 1.0.0 |
|---|---|---|
| Default signal | Data chips modified every image block, producing dense visible grain. | The `invisible` profile embeds only in blocks that pass the texture gate. |
| Photo113 RGB PSNR | 30.7 dB | 40.3 dB |
| Pixels with chroma change over 8 levels | 23,000 | 831 |
| Photo113 JPEG output size | 362 KiB | 334 KiB |
| Fixed envelope overhead | 2,366 bytes | 1,278 bytes |
| Carrier compatibility | Historical carriers | Does not read carriers from 0.2.0. |

The `strong` profile in 1.0.0 uses dense embedding for smooth images and documents, with visible
changes. The `invisible` profile can refuse an image that lacks enough texture. Recovery after
image transformations depends on the image and transformation; see the measurement tables before
choosing how to share a carrier.
