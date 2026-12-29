# Cryptwell format v2

Status: **experimental (v2 draft)**. Supersedes v1 (carriers written by cryptwell 0.1.0 are not
readable by 0.2). The envelope (section 6) is byte-compatible with v1; the signal, bootstrap and
framing layers changed to fix the defects found in the independent review of 0.1.0:

| v1 defect | v2 change |
|---|---|
| documents / saturated images produced unreadable carriers with exit 0 | luma-plane embedding with per-block contrast compression and DC headroom; every carrier is read back before it is written |
| erasure rule discarded correct bytes (failure at q ≤ 35) | hard decisions first, confidence erasures only as a second pass |
| bootstrap tied to image size; any crop or resize killed it | tiled bootstrap independent of image size; orientation, scale and shift search |
| high-frequency slots failed first | slots chosen by quantization step, per-slot step ∝ quantization weight |
| RGB round trip corrupted luma in saturated colours | native YCbCr decoding/encoding, chroma desaturated only where the pattern would leave the gamut |
| KDF cost read from an unauthenticated header; Argon2id per slot | cost pinned to ≤ reference; one Argon2id pass per extract |

All multi-byte integers are **little-endian**. Nothing depends on struct layout or native
endianness. Maximum sizes are checked before allocation.

## 1. Carrier and signal

* Input may be JPEG (decoded natively to YCbCr), PNG or WebP (decoded to RGB, converted with
  BT.601 full range). The carrier is written as a baseline JPEG, 4:4:4, quality 95.
* Dimensions `256..=8192` px. Only full 8×8 luma blocks are used (`bw = floor(w/8)`,
  `bh = floor(h/8)`), numbered raster-wise `b = by*bw + bx`. This is the **canonical grid**.
* Each block carries up to 10 **chips**, one per slot. Slot `s` is DCT coefficient `(u, v)`
  (`u` vertical, `v` horizontal frequency index). `Q` is the libjpeg Annex-K luma quantization
  step (quality 50) of that coefficient:

  | s | (u,v) | Q | s | (u,v) | Q |
  |---|---|---|---|---|---|
  | 0 | (0,2) | 10 | 5 | (1,2) | 14 |
  | 1 | (2,0) | 14 | 6 | (2,1) | 13 |
  | 2 | (0,3) | 16 | 7 | (2,2) | 16 |
  | 3 | (3,0) | 14 | 8 | (1,3) | 19 |
  | 4 | (1,1) | 12 | 9 | (3,1) | 17 |

* The DCT is the orthonormal 8×8 DCT-II applied to `Y - 128` (separable, float32).
* A **position** is `(block, slot)`; the position index is `p = b*10 + s`, total `P = bw*bh*10`.

### 1.1 QIM chip

A chip encodes one bit into coefficient `c` with the slot step `Δ_s` and dither `d ∈ [0, Δ_s)`:

```
embed:  anchor = d + (bit ? Δ/2 : 0);  c' = anchor + Δ * round((c - anchor)/Δ)
decode: q = (c - d) mod Δ  (in [0,Δ));  bit = (Δ/4 <= q < 3Δ/4)
        confidence = min(|q-Δ/4|, |q-3Δ/4|) / (Δ/4)      (0 on a decision boundary, 1 at a lattice point)
```

`Δ_s = Δ_base * max(0.75, Q_s / 16)`. With `Δ_base = 64` the steps are 48..76; with 96 they are
72..114. Because the step tracks the quantization step, all slots leave the JPEG quantization
noise margin at roughly the same quality.

### 1.2 Profiles

| id | name | Δ_base | minimum repetition | notes |
|---|---|---|---|---|
| 1 | balanced | 64 | 2 | higher capacity, less visible |
| 2 | robust | 96 | 4 | survives lower quality and heavier filtering |

The repetition actually used (section 3) is raised automatically when the image has spare
positions, up to 8, and stored in the bootstrap.

### 1.3 Embedding in the luma plane

The pattern is embedded into the luma an RGB consumer reconstructs
(`Y' = 0.299 R + 0.587 G + 0.114 B` after clamping the YCbCr → RGB conversion), so that both
native-Y and RGB readers see the same chips. For every block that carries chips:

1. the block's own AC coefficients are scaled by a factor `f` (starting at 1, multiplied by 0.85
   while needed) so that content plus pattern fits in `[12, 243]`;
2. chips are snapped to the QIM lattice;
3. the DC term is shifted so no pixel is below 12 or above 243;
4. chroma of the block is scaled towards neutral by the largest factor `a ≤ 1` that keeps every
   pixel inside the RGB gamut for the block's whole luma range.

A carrier is then **verified**: the encoded JPEG is decoded again (native luma and RGB path) and
the frame must decode with at most 25 % (luma) / 50 % (RGB path) of the Reed–Solomon budget
used. If the RGB path fails, chroma is desaturated further (×0.6, ×0.3) and the block is
re-embedded; a carrier that still fails is refused with exit 4.

### 1.4 Dither and placement PRNG

`splitmix64(m)` = `z ^= z>>30; z *= 0xBF58476D1CE4E5B9; z ^= z>>27; z *= 0x94D049BB133111EB; z ^= z>>31` (u64 wrapping).

```
Prng(key[32], stream):
    h = FNV-1a-64 over key bytes (offset 0xcbf29ce484222325, prime 0x100000001b3)
    s = h XOR (stream * 0x9E3779B97F4A7C15)
    repeat 3 times: s = splitmix64(s XOR 0x5DEECE66D1CEB0A7)
    next_u64(): s = s + 0x9E3779B97F4A7C15; return splitmix64(s)
dither(index) = (next_u64() >> 40) / 2^24 * Δ_s        // fresh Prng per index
```

Payload dither key = the 28-byte locator seed zero-padded to 32 bytes with `key[0] ^= 0xD1`,
`key[1] ^= 0x7E`, stream = chip index. Bootstrap dither key = 32 zero bytes with `"CWLP"` in
bytes 0..4, stream = chip index.

Placement permutation of `0..P`: Fisher–Yates, `Prng(seed padded to 32 bytes, 0x5EE0EDD1)`,
`for i in (P-1..1) descending: j = next_u64() mod (i+1); swap(perm[i], perm[j])`.

## 2. Bootstrap (public)

48 plain bytes:

| offset | size | field |
|---|---|---|
| 0 | 4 | magic `CWLP` (43 57 4C 50) |
| 4 | 1 | version = 2 |
| 5 | 1 | profile id |
| 6 | 1 | slot count = 10 |
| 7 | 1 | payload repetition `r` (1..=15) |
| 8 | 2 | blocks_w (u16) |
| 10 | 2 | blocks_h (u16) |
| 12 | 4 | frame_len (u32, bytes of the complete frame, section 3) |
| 16 | 28 | locator seed (random per payload, public) |
| 44 | 4 | CRC-32 (IEEE) of bytes 0..44 |

The 48 bytes are encoded with the systematic RS(255,48) code of section 4 into 255 bytes = 2040
chips. Chip `i` is bit `(i mod 8)` (MSB first) of byte `floor(i/8)`, and **all eight chips of a
byte use the same slot** `floor(i/8) mod 10`. A slot that a transform makes unreliable therefore
damages whole bytes, which the decoder declares as erasures, instead of corrupting bits of
every byte.

### 2.1 Tiled placement

Bootstrap positions are defined on a 64×64-block **tile** (40960 positions) and repeated on
every tile of the canonical grid:

```
p_i = floor(i * 40960 / 2040)             // 0 <= p_i < 40960
tx = (p_i / 10) mod 64, ty = p_i / 640, slot = (i / 8) mod 10
chip i is written to every block (tx + 64a, ty + 64b), a,b >= 0, inside the grid
```

The bootstrap therefore does not depend on the image size, is present in every part of the
image, and survives crops. The decoder scans the 64×64 tile-relative offsets, using the 40
chips of the five known header bytes (magic, version) as a cheap pre-filter, decodes the
best candidates with RS errors-and-erasures decoding, and checks magic, version and CRC.

Payload positions never collide with bootstrap positions: the permutation skips every position
used by any tile copy.

## 3. Frame

```
frame = frame_len u32 | envelope | crc32(envelope)
```

`frame_len = 4 + envelope_len + 4`. The frame is split into 191-byte chunks (last chunk zero
padded), each encoded to a 255-byte codeword (section 4). With `ncw` codewords, coded byte
`(c, j)` (codeword `c`, index `j`) is placed at linear index `j*ncw + c` (column interleave, so
the bytes of one codeword are spread across the whole image). Each linear byte becomes 8 chips,
MSB first; each chip is repeated `r` times at consecutive payload positions. Payload position
`L` is the `L`-th entry of the seeded permutation after skipping all bootstrap positions.

`r` is chosen by the embedder as the largest value ≤ 8 for which `ncw*255*8*r` positions fit,
but at least the profile minimum, and stored in the bootstrap.

Decoding: chips of one bit are combined by summing signed confidences over the copies present;
the sign is the hard bit and `|sum| / n` is the bit confidence (byte confidence = minimum over
its 8 bits). A bit with no copy at all makes its byte an erasure. Each codeword is decoded with
hard decisions (plus erasures for absent bytes) first; only if that fails are bytes below a
confidence threshold (0.3, 0.5, 0.7, 0.9) added as erasures. The frame CRC must verify before
the envelope is parsed.

## 4. Reed–Solomon

GF(256), primitive polynomial `0x11D`, generator `α = 2`. Systematic code; generator polynomial
`g(x) = Π_{i=0}^{n-k-1} (x + α^i)`; syndromes `S_i = c(α^i)`, `i in 0..n-k`. Decoding corrects
any pattern with `2e + s ≤ n-k` (errors `e`, erasures `s`) using Berlekamp–Massey on Forney
syndromes, Chien search and Forney magnitudes. Parameters: RS(255,48) bootstrap, RS(255,191)
frame.

## 5. Geometric recovery

The reader reconstructs the canonical grid from a received image before reading:

1. **Orientation** – the eight dihedral orientations are tried at scale 1.
2. **Scale** – the canonical width is swept over multiples of 8 in `[w/3, 5w]` with the aspect
   ratio preserved (±4 px); for each candidate only the blocks holding the known header chips
   are resampled (bicubic Catmull–Rom, half-pixel centres) and scored. The best candidates are
   resampled fully.
3. **Shift** – the tile-relative block offset is found by the header-chip scan (section 2.1);
   a sub-pixel offset left by a non-block-aligned crop is found by a separable phase search in
   steps of 0.25 px. The absolute block offset is resolved by decoding the frame (CRC) for the
   offsets consistent with the tile offset.
4. **Gain** – the bootstrap lattice is a public pilot: for each slot the gain `g` that lands its
   chips most exactly on the lattice is estimated (`c/g` before decoding). The frame is decoded
   with unity gains first and with the estimated gains only if that fails.

Blocks of the canonical grid that lie outside the received image are absent; their chips are
erasures.

## 6. Envelope (unchanged from v1)

Header (40 bytes):

| off | size | field | value |
|---|---|---|---|
| 0 | 4 | magic `CWLE` | 43 57 4C 45 |
| 4 | 1 | version | 1 |
| 5 | 1 | flags | 0 |
| 6 | 1 | kdf_id | 1 = Argon2id v1.3 |
| 7 | 1 | aead_id | 1 = ChaCha20-Poly1305 (RFC 8439) |
| 8 | 1 | kem_id | 1 = ML-KEM-768 (FIPS 203) |
| 9 | 1 | comp_id | 1 = raw DEFLATE (RFC 1951, zlib level 9) |
| 10 | 4 | msg_len | uncompressed UTF-8 length, 1..=1048576 |
| 14 | 4 | argon_m_kib | memory in KiB, 1..=65536 (reference: 65536) |
| 18 | 4 | argon_t | iterations, 1..=3 (reference: 3) |
| 22 | 1 | argon_p | parallelism, 1..=8 (reference: 1) |
| 23 | 1 | n_slots | 2 |
| 24 | 16 | salt | random |

A header may request **less** KDF work than the reference, never more (v1 accepted up to 1 GiB
and 16 iterations from the unauthenticated header).

Recipient slot (1149 bytes), slot 0 = sender, slot 1 = receiver, in this order:

| off | size | field |
|---|---|---|
| 0 | 1 | slot_id (0 or 1, must equal the slot position) |
| 1 | 12 | wrap nonce (random) |
| 13 | 1088 | ML-KEM-768 ciphertext for the recipient's public key |
| 1101 | 48 | wrapped DEK: ChaCha20-Poly1305(DEK ‖ 16-byte tag) |

Body: `content_nonce[12] | ciphertext` where `ciphertext = ChaCha20-Poly1305(compressed message) ‖ tag[16]`.

Envelope length is `40 + 2*1149 + 12 + compressed_len + 16`.

### 6.1 Key derivation

```
argon   = Argon2id(passphrase, salt, m_kib, t, p, 32 bytes)          // computed once per extract
ikm     = kem_shared_secret[32] || argon[32]                        (fixed order)
wrap_key(slot) = HKDF-SHA-256(ikm, salt = envelope salt,
                              info = "Cryptwell v1 DEK wrap slot " || ASCII('0'|'1'))   [32 bytes]
DEK     = 32 random bytes, fresh per message
```

### 6.2 Associated data

```
wrap AD (slot i)    = header[40] || slot_id || kem_ct[i]
content AD          = header[40] || kem_ct[0] || kem_ct[1] || bootstrap_plain[48]
```

The bootstrap fields (including the repetition, grid size and seed) are authenticated by the
content AEAD, so tampering with them can only produce an authentication failure.

## 7. Key file

Unchanged from v1: magic `CWKL`, version 1, kind (0 private, 1 public), kem_id 1, key_len u16,
FIPS 203 encoding of the ML-KEM-768 key (2400 private, 1184 public bytes). Private keys are
created with mode 0600 where supported. Fingerprint = first 16 bytes of `SHA-256(0x01 || public
key)` in hex.

## 8. Exit codes

| code | meaning |
|---|---|
| 0 | success |
| 1 | usage / invalid parameters / unsupported profile |
| 2 | recovery failure: malformed image, no bootstrap, uncorrectable frame, unsupported version |
| 3 | credentials: wrong private key, wrong passphrase, failed authentication |
| 4 | capacity: the image cannot carry the message at the profile, or the carrier failed read-back verification |
| 5 | I/O error, including refusing to overwrite an existing file |
| 6 | internal error |

## 9. Open items

* Aspect-ratio changes and small-angle rotations are not covered by the geometric search.
* The gain model is one gain per slot; it does not model the frequency mixing a strong
  resampling filter introduces between neighbouring coefficients.
* Sender authentication (signatures) is out of scope.
