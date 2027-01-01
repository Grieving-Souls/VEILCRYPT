# VeilCrypt format v3

This is the carrier format used by official VeilCrypt version 2 (release v1.0.0).

All integers little-endian. "Block" means an 8x8 block of the luma plane at the canonical grid
(`blocks_w x blocks_h` full blocks of the source image). The DCT is orthonormal (JPEG
normalization with the 8x8 basis scaled so that a constant block of value v has DC = 8v).

## 1. Signal

Ten DCT coefficients per block are *slots*:

| slot | (u, v) | Annex-K Q | slot | (u, v) | Annex-K Q |
|---|---|---|---|---|---|
| 0 | (0, 2) | 10 | 5 | (1, 2) | 14 |
| 1 | (2, 0) | 14 | 6 | (2, 1) | 13 |
| 2 | (0, 3) | 16 | 7 | (2, 2) | 16 |
| 3 | (3, 0) | 14 | 8 | (1, 3) | 19 |
| 4 | (1, 1) | 12 | 9 | (3, 1) | 17 |

A *chip* is one bit stored by quantization-index modulation in one slot: the coefficient is
moved to the nearest point of the lattice `dither + k·Δ_s + bit·Δ_s/2`, where
`Δ_s = Δ_base · max(0.75, Q_s / 16)` and the dither is a keyed pseudo-random value in `[0, Δ_s)`.
Slots 0–7 are payload slots (one coded byte per block, bit i in slot i); slot 8 and 9 are not
used for payload. `Δ_base` is 48 for the `invisible` profile and 64 for `strong`.

Chips are embedded into the RGB-path luma (the luma a viewer reconstructs from the stored RGB),
so that every consumer sees the same lattice. Chroma is left alone except that a pixel whose
final RGB would fall outside the gamut has its chroma scaled down by the minimum needed amount.

### Perceptual gate (profile `invisible`, bootstrap mode 0)

The *activity* of a block is the energy (sum of squares) of all its AC coefficients other than
the eight payload slots — coefficients the chips never touch. The embedder uses the blocks whose
activity in the source image is at least **1 500**, and records in the bootstrap the share of
all blocks that passed (the *coverage*, in percent). The reader ranks the blocks of the
received image by activity and uses the most textured `coverage` percent of them. A rank is
used rather than the absolute threshold because blur, resizing and recompression change
energies (by very different factors at different frequencies) but keep their order; the
reader's set therefore still matches the embedder's. Blocks outside the gate are reported as
absent chips (erasures).

Profile `strong` (mode 1) places chips in every block with per-block contrast compression and
DC headroom so nothing clips (the 0.2.0 signal). Its coverage is 100.

## 2. Bootstrap (public, 48 bytes)

| offset | field | size |
|---|---|---|
| 0 | magic `VLC1` | 4 |
| 4 | version u8 (= 3) | 1 |
| 5 | profile u8 (1 = invisible, 2 = strong, 3 = whatsapp) | 1 |
| 6 | coverage u8 (1..=100, see section 1) | 1 |
| 7 | repeats u8 (1..=8) | 1 |
| 8 | mode u8 (bit 0: 0 = gated, 1 = every block; bit 7: graph placement flag) | 1 |
| 9 | code u8: RS data bytes k per codeword, one of 191, 160, 128, 96 | 1 |
| 10 | blocks_w u16 | 2 |
| 12 | blocks_h u16 | 2 |
| 14 | frame_len u32 | 4 |
| 18 | seed[26] | 26 |
| 44 | crc32 of bytes 0..44 | 4 |

The bootstrap is encoded with RS(255,48): 255 coded bytes. Coded byte `j` lives in block
`sub_block(j)` of every 32x32-block sub-tile (256x256 pixels): bit i in slot i. `sub_block` is a
public Fisher–Yates permutation of the 1024 blocks of a sub-tile keyed by `"VLC1s"`. A sub-tile
that is only partly inside the image contributes the blocks that exist. In gated mode a copy is
only embedded when its block passes the gate, so a flat region costs absent copies, not errors.

The reader finds the bootstrap without knowing the grid origin: it scans all sub-tile-relative
offsets (0..32, 0..32), scores the 40 chips of the five known header bytes (`VLC1`, version 3)
over all copies (at coverage hypotheses 100 % and 40 %), ranks candidates by the lattice fit of
the bootstrap chips, and accepts the first offset whose RS decoding yields a valid CRC and
magic. Because the coverage byte and the gain are not known yet, the reader decodes the
bootstrap under hypotheses: coverage 100, 50, 30 or 15 %, each at uniform gains 1.0, 0.8, 0.65,
1.5 or 2.2. Per-slot gains are then estimated from the chips in the most textured 30 % of
pattern blocks (the public lattice is a pilot for blur, resize, contrast changes and
sharpening), and the frame is read with the bootstrap's own coverage rank.

## 3. Frame

`frame_len u32 | envelope | crc32(envelope)`. The frame is split into RS(255, k) codewords
(systematic, GF(256), described in `src/rs.rs`). Coded byte `lin` of codeword `c`, index `j`
(`lin = j·ncw + c`) is placed at walk positions `lin·repeats .. lin·repeats + repeats − 1`.

The walk is the seeded Fisher–Yates permutation of all blocks, skipping every pattern block;
walk position `n` holds coded byte `n / repeats`, copy `n % repeats`, with bit i in slot i. The
dither of chip (byte `b`, bit `i`, copy `r`) is `payload_dither(seed, b·8·repeats + i·repeats + r)`.

Decoding combines the `repeats` copies of each bit as a signed sum of confidences, declares a
byte erased when every copy of one of its bits is absent, decodes with hard decisions first and
adds low-confidence bytes as erasures only when a codeword cannot be corrected otherwise.

### Choosing `k` and `repeats` (embed time)

Candidates are tried in order: `repeats` from the profile minimum upwards, and for each
`repeats` the codes 191, 160, 128, 96. A candidate must fit in the non-pattern blocks and its
exact erasure load — computed on the real walk from the blocks that pass the gate — must use at
most 80 % of the correction budget of every codeword. The first candidate whose encoded carrier
also reads back (frame CRC through both the native luma and the RGB path) is written.

## 4. Envelope v2 (`src/envelope.rs`)

| field | size |
|---|---|
| header: magic `VCLE`, version 2, kdf 1 (Argon2id), aead 1 (ChaCha20-Poly1305), kem 1 (ML-KEM-768), comp 1 (DEFLATE), msg_len u32, argon_m_kib u32, argon_t u32, argon_p u8, n_slots u8 = 2, salt[16] | 40 |
| slot 0 (sender): id 0, wrap_nonce[12], wrapped_dek[48] | 61 |
| slot 1 (receiver): id 1, wrap_nonce[12], kem_ct[1088], wrapped_dek[48] | 1 149 |
| body: content_nonce[12], ciphertext (compressed_len + 16) | 12 + n + 16 |

Wrap AD = header ‖ slot_id ‖ kem_ct (receiver only). Content AD = header ‖ kem_ct ‖
bootstrap_plain(48). Envelope overhead: 1 278 bytes; frame overhead: 8 bytes.

## 5. Containers

`jpg`: baseline JPEG, 4:4:4, quality 97. `png`: lossless RGB. The input may be JPEG (decoded
natively to YCbCr), PNG or WebP. Readers accept either container; the canonical grid is always
the full-block grid of the stored image (`blocks_w × blocks_h`).

## 6. Geometric recovery

The reader tries the image's own grid in all eight dihedral orientations first, then sweeps
canonical widths from w/3 to 2w (scale 0.5–3) per orientation, resampling the luma plane with a
Catmull–Rom kernel onto the canonical grid and scoring the known header chips. Sub-pixel phase
is refined at 0.25 px when the header is not clean. A wall-clock budget of 60 s bounds the
search.

## Open items

* The sender-slot key derivation (section 4 / SECURITY.md) has not been independently reviewed.
* Non-block-aligned crops and 50 % resizing are not recovered in gated mode.
* The gate value (1 500) and `Δ_base` (48) were tuned on eight 1024x1024 photographs; a wider
  corpus may suggest different values.
* Sharpening (unsharp mask) is not recovered: the amplified chip pattern exceeds the clip
  margin of the block-aligned layout.


## VeilCrypt 1.1 placement extension

New embeds set bit 7 of the bootstrap mode byte. The low bit keeps its original meaning
(perceptually gated or all-block/strong). With bit 7 set, the 32-byte payload PRNG key carries
a reserved marker and `block_walk` uses the keyed implicit-graph permutation implemented by
`graph_permutation`. Readers select the same walk from the bootstrap. If bit 7 is clear, readers
use the original v3 Fisher–Yates walk, preserving compatibility with existing carriers. The
bootstrap tile placement itself remains unchanged.


## 4. VeilCrypt 1.1 placement extension

New embeds set bit 7 of the bootstrap mode byte. The low bit retains its v3 meaning (gated or
all-block). With bit 7 set, the payload block order is generated by an implicit directed graph: each
vertex has eight keyed affine edges, and a deterministic keyed walk visits every vertex once. A
keyed restart handles vertices whose outgoing neighbors have already been visited. The bootstrap
layout itself is unchanged. When bit 7 is clear, readers retain the original v3 Fisher–Yates
placement, so old v3 carriers remain readable.

Profile id 3 (`whatsapp`) uses perceptual gating, four repetitions and a larger chip step. It trades
capacity for additional redundancy and is experimental; WhatsApp transforms vary by device,
network, media settings and send mode.
