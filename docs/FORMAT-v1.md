> **Superseded by format v2** (`FORMAT-v2.md`). Kept for reference only; cryptwell 0.2.0 does not
> read v1 carriers.

# Cryptwell format v1

Status: **experimental (v1 draft)**. Frozen fields are byte-exact; the "Open items before stable"
section lists what still has to be decided before the format may be called stable.
All multi-byte integers are **little-endian**. Nothing in the format depends on struct
layout, native endianness, or paths. Maximum sizes are checked before allocation.

## 1. Carrier and signal

* Carrier: baseline JPEG (grayscale, RGB, or CMYK decoded to RGB), dimensions `256..=8192` px.
* Luma `Y = 0.299 R + 0.587 G + 0.114 B` is computed from the decoded pixels. Only full 8x8
  blocks are used (`bw = floor(w/8)`, `bh = floor(h/8)`), numbered raster-wise `b = by*bw + bx`.
* Each block carries up to 12 **chips**, one per slot. Slot `s` maps to DCT coefficient `(u,v)`:

  | s | (u,v) | s | (u,v) | s | (u,v) |
  |---|---|---|---|---|---|
  | 0 | (0,3) | 4 | (2,2) | 8 | (0,2) |
  | 1 | (3,0) | 5 | (3,1) | 9 | (2,0) |
  | 2 | (1,2) | 6 | (1,3) | 10 | (1,1) |
  | 3 | (2,1) | 7 | (3,2) | 11 | (4,0) |

* The DCT is the orthonormal 8x8 DCT-II applied to `Y - 128` (separable, float32).
* A **position** is `(block, slot)`; the position index is `p = b*12 + s`, total `P = bw*bh*12`.

### 1.1 QIM chip

A chip encodes one bit into coefficient `c` with step `Δ` (profile) and dither `d ∈ [0,Δ)`:

```
embed:  anchor = d + (bit ? Δ/2 : 0);  c' = anchor + Δ * round((c - anchor)/Δ)
decode: q = (c - d) mod Δ  (in [0,Δ));  bit = (Δ/4 <= q < 3Δ/4)
        confidence = min(|q-Δ/4|, |q-3Δ/4|) / (Δ/4)      (0 on a decision boundary, 1 at lattice point)
```

The embedder re-encodes the carrier at JPEG quality 95 after writing the modified blocks.

### 1.2 Profiles

| id | name | Δ | repetition `r` | advertised recompression |
|---|---|---|---|---|
| 1 | balanced | 64 | 2 | JPEG quality ≥ 40 (measured) |
| 2 | robust | 96 | 4 | JPEG quality ≥ 30 (measured) |

### 1.3 Dither and placement PRNG

`splitmix64(m)` = `z ^= z>>30; z *= 0xBF58476D1CE4E5B9; z ^= z>>27; z *= 0x94D049BB133111EB; z ^= z>>31` (u64 wrapping).

```
Prng(key[32], stream):
    h = FNV-1a-64 over key bytes (offset 0xcbf29ce484222325, prime 0x100000001b3)
    s = h XOR (stream * 0x9E3779B97F4A7C15)
    repeat 3 times: s = splitmix64(s XOR 0x5DEECE66D1CEB0A7)
    next_u64(): s = s + 0x9E3779B97F4A7C15; return splitmix64(s)
dither(index) = (next_u64() >> 40) / 2^24 * Δ        // 24-bit fixed point, fresh Prng per index
```

Payload dither key = locator seed with `key[0] ^= 0xD1`, `key[1] ^= 0x7E`, stream = chip index.
Bootstrap dither key = 32 zero bytes with `"CWLP"` in bytes 0..4, stream = chip index.

Placement permutation of `0..P`: Fisher–Yates, `Prng(seed, 0x5EE0EDD1)`,
`for i in (P-1..1) descending: j = next_u64() mod (i+1); swap(perm[i], perm[j])`.

## 2. Bootstrap (public)

48 plain bytes:

| offset | size | field |
|---|---|---|
| 0 | 4 | magic `CWLP` (43 57 4C 50) |
| 4 | 1 | version = 1 |
| 5 | 1 | profile id |
| 6 | 2 | reserved = 0 |
| 8 | 4 | frame_len (u32, bytes of the complete frame, section 3) |
| 12 | 32 | locator seed (random per payload, public) |
| 44 | 4 | CRC-32 (IEEE) of bytes 0..44 |

The 48 bytes are zero-padded to `k = 48` and encoded with the systematic RS(255,48) code of
section 4 into 255 bytes = 2040 chips. Bootstrap positions are seed-independent:
`p_i = floor(i * P / 2040)` for `i in 0..2040`, chip `i` is bit `(i mod 8)` (MSB first) of
byte `floor(i/8)`. The decoder corrects up to 103 byte errors, then checks magic, version and CRC.

## 3. Frame

```
frame = frame_len u32 | envelope | crc32(envelope)
```

`frame_len = 4 + envelope_len + 4`. The frame is split into 191-byte chunks (last chunk zero padded),
each encoded to a 255-byte codeword (section 4). With `ncw` codewords, coded byte `(c, j)`
(codeword `c`, index `j`) is placed at linear byte index `j*ncw + c` (column interleave, so the
bytes of one codeword are spread across the whole image). Each linear byte becomes 8 chips, MSB
first; each chip occupies `r` consecutive payload positions. Payload position `L` is the `L`-th
entry of the seeded permutation after skipping all bootstrap positions.

Decoding: chips of one bit are combined by summing signed confidences; the sign is the hard bit and
`|sum| / r` is the byte confidence (minimum over its 8 bits). Bytes with confidence < 0.4 are
erasures. The frame CRC must verify before the envelope is parsed.

## 4. Reed–Solomon

GF(256), primitive polynomial `0x11D`, generator `α = 2`. Systematic code; generator polynomial
`g(x) = Π_{i=0}^{n-k-1} (x + α^i)`; syndromes `S_i = c(α^i)`, `i in 0..n-k`. Decoding corrects any
pattern with `2e + s ≤ n-k` (errors `e`, erasures `s`) using Berlekamp–Massey on Forney
syndromes, Chien search and Forney magnitudes. Parameters: RS(255,48) bootstrap, RS(255,191) frame.

## 5. Envelope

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
| 14 | 4 | argon_m_kib | memory in KiB, 1..=1048576 (reference: 65536) |
| 18 | 4 | argon_t | iterations, 1..=16 (reference: 3) |
| 22 | 1 | argon_p | parallelism, 1..=8 (reference: 1) |
| 23 | 1 | n_slots | 2 |
| 24 | 16 | salt | random |

Recipient slot (1149 bytes), slot 0 = sender, slot 1 = receiver, in this order:

| off | size | field |
|---|---|---|
| 0 | 1 | slot_id (0 or 1, must equal the slot position) |
| 1 | 12 | wrap nonce (random) |
| 13 | 1088 | ML-KEM-768 ciphertext for the recipient's public key |
| 1101 | 48 | wrapped DEK: ChaCha20-Poly1305(DEK ‖ 16-byte tag) |

Body: `content_nonce[12] | ciphertext` where `ciphertext = ChaCha20-Poly1305(compressed message) ‖ tag[16]`.

Envelope length is `40 + 2*1149 + 12 + compressed_len + 16`.

### 5.1 Key derivation

```
argon   = Argon2id(passphrase, salt, m_kib, t, p, 32 bytes)
ikm     = kem_shared_secret[32] || argon[32]        (fixed order)
wrap_key(slot) = HKDF-SHA-256(ikm, salt = envelope salt,
                              info = "Cryptwell v1 DEK wrap slot " || ASCII('0'|'1'))   [32 bytes]
DEK     = 32 random bytes, fresh per message
```

### 5.2 Associated data

```
wrap AD (slot i)    = header[40] || slot_id || kem_ct[i]
content AD          = header[40] || kem_ct[0] || kem_ct[1] || bootstrap_plain[48]
```

A wrapped-key ciphertext or tag is never part of its own AD. The bootstrap fields are
authenticated by the content AEAD, so tampering with the seed or frame length can only produce
an authentication failure, never accepted plaintext.

### 5.3 Open

Validate the header and lengths (reject unknown ids, KDF costs above the bounds, msg_len bounds)
before any KDF or KEM work. Derive `argon`, decapsulate the slot, derive the wrap key, unwrap the
DEK (failure = authentication failure), decrypt the content, verify `msg_len`, inflate with a
bounded reader, validate UTF-8. Any failure yields no plaintext. If the slot does not open, the
reference implementation tries the other slot with the same private key.

## 6. Key file

| off | size | field |
|---|---|---|
| 0 | 4 | magic `CWKL` |
| 4 | 1 | version = 1 |
| 5 | 1 | kind: 0 private, 1 public |
| 6 | 1 | kem_id = 1 |
| 7 | 1 | reserved = 0 |
| 8 | 2 | key_len (2400 private, 1184 public) |
| 10 | key_len | FIPS 203 encoding of the ML-KEM-768 decapsulation or encapsulation key |

Private key files are created with mode 0600 where supported. Fingerprint = first 16 bytes of
`SHA-256(0x01 || public key)` in hex.

## 7. Exit codes

| code | meaning |
|---|---|
| 0 | success |
| 1 | usage / invalid parameters / unsupported profile |
| 2 | recovery failure: malformed image, no bootstrap, uncorrectable frame, unsupported version |
| 3 | credentials: wrong private key, wrong passphrase, failed authentication |
| 4 | capacity: the image cannot carry the message at the profile |
| 5 | I/O error, including refusing to overwrite an existing file |
| 6 | internal error |

## 8. Open items before a stable v1

* Independent (non-Rust) implementation must reproduce the DCT (float32 orthonormal) closely
  enough; the tolerated numeric deviation has to be specified.
* Resize/crop/geometric resilience is not covered; a synchronization pilot would be required.
* The reference Argon2 cost (64 MiB, t=3) is fixed by the embedder; a negotiated cost is future work.
* Sender authentication (signatures) is out of scope.
