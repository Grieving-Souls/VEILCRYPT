# Cryptwell

Cryptwell carries an encrypted text note inside an image. The sender embeds the note with
their own public key, the receiver's public key and a shared passphrase. Either party can later
recover the exact note with **their own private key and the same passphrase**; nobody else can.

Recovery is **measured**, not promised. Every carrier is verified by reading it back before it
is written, and the reader rebuilds the signal's block grid after the image has been resized,
cropped, rotated, flipped, recompressed or filtered. See [docs/MEASUREMENTS.md](docs/MEASUREMENTS.md)
for the full matrix and the limits.

## Security design

| layer | primitive |
|---|---|
| Key exchange | ML-KEM-768 (FIPS 203) via the RustCrypto `ml-kem` crate, encapsulated independently to sender and receiver |
| Passphrase | Argon2id v1.3 (64 MiB, t=3, p=1) with a per-message random salt; a header may ask for less work, never more |
| Key derivation | HKDF-SHA-256 over `kem_shared_secret ‖ argon2id` with a versioned, slot-bound label |
| Content encryption | ChaCha20-Poly1305 (RFC 8439) under a fresh random 256-bit DEK |
| DEK wrapping | one ChaCha20-Poly1305 wrapping per recipient; the other private key is never needed |
| Compression | DEFLATE before encryption |
| Integrity | AEAD over header, both KEM ciphertexts, recipient slot and the public bootstrap fields |

Key possession does **not** authenticate the sender. Anyone holding either private key and the
passphrase can read the message. The hidden signal is detectable; it is not invisible.

## Install / build

    cargo build --release            # binary at target/release/cryptwell
    cargo test --release            # unit, end-to-end, CLI and fixture tests

## Usage

    # 1. Both parties create a key pair (private file mode 0600, *.pub is shared)
    cryptwell keygen --out alice.key
    cryptwell keygen --out bob.key

    # 2. Sender: write the note into alice-carrier.jpg (message from stdin or --message-file).
    #    The input may be a JPEG, PNG or WebP; the output is always a JPEG.
    printf 'Meet at 18:30 👋\n' | cryptwell embed --input photo.jpg --output note.jpg \
        --sender-pub alice.key.pub --receiver-pub bob.key.pub --profile balanced

    # 3. Receiver (or sender) recovers it; wrong keys/passphrases produce no plaintext
    cryptwell extract --input note.jpg --key bob.key

    # Capacity and dimensions without decrypting anything
    cryptwell inspect --input photo.jpg

Passphrases are prompted with no echo. When stdin is not a terminal (scripts, pipes) the
passphrase is read as one line from stdin. For a protected input file, you can use an inherited
descriptor:

    cryptwell extract --input note.jpg --key bob.key --passphrase-fd 3 \
        3< /secure/path/cryptwell-passphrase.txt

Never put the passphrase in arguments or environment variables.

### Profiles

| profile | base step / min. repetition | quality (luma PSNR) | capacity 1024x1024 (approx.) | intended for |
|---|---|---|---|---|
| `balanced` (default) | Δ64, 2x | ≈ 30–36 dB on photos | 4 884 compressed bytes at 1024x1024 | quality ≥ ~25, resize, crops, rotation |
| `robust` | Δ96, 4x | ≈ 24–30 dB on photos | 1 255 compressed bytes at 1024x1024 | quality ≥ ~20, blur ≤ 1 px, heavier processing |

The repetition is raised automatically (up to 8) when the image has spare positions; short notes
in large images therefore get far more protection than the minimum. Capacity is checked
**before** any output is written; an image that cannot carry the note is refused with exit code 4.
The envelope overhead is 2 366 bytes, so the smallest carrier for a one-byte note is about
600x600 (balanced) or 880x880 (robust).

### Exit codes

0 success · 1 usage · 2 recovery failure (no bootstrap / uncorrectable / unsupported version) ·
3 credentials (wrong key, wrong passphrase, failed authentication) · 4 capacity or verification
failure · 5 I/O · 6 internal.

## What changed in 0.2 (format v2)

The 0.1.0 release was reviewed independently and found to write unreadable carriers for
documents and screenshots, to fail recompression below quality 40 because of a decoder
heuristic, and to lose the payload on any resize or crop. Version 0.2 is a redesign of the
signal layer (the envelope is unchanged):

* luma-plane embedding with per-block contrast compression and DC headroom, so documents,
  screenshots, night shots and saturated colours are valid carriers;
* read-back verification through both the native-luma and the RGB path before any output;
* hard-decision decoding first, confidence erasures only as a second pass;
* ten quantization-aware slots with per-slot steps proportional to their quantization weight;
* a tiled, size-independent bootstrap, per-slot gain estimation from the bootstrap lattice
  (the public lattice acts as a pilot for blur, resize and contrast changes), and adaptive
  repetition;
* orientation, scale, sub-pixel shift and crop recovery (`docs/FORMAT-v2.md`, section 5);
* one Argon2id pass per extract, KDF cost pinned to at most the reference, PNG/WebP input,
  passphrase on stdin when there is no terminal.

Carriers written by 0.1.0 are not readable by 0.2.

## Layout

    src/main.rs         CLI (clap), exit codes, user messages
    src/lib.rs          embed / extract / inspect, read-back verification, geometric search
    src/envelope.rs     v1 envelope: Argon2id, HKDF, ML-KEM, AEAD, DEFLATE
    src/keys.rs         ML-KEM-768 key files and fingerprint
    src/frame.rs        bootstrap, RS coding, interleaving, soft combining, dither
    src/rs.rs           systematic RS(255,k) over GF(256), errors-and-erasures decoding
    src/jpeg_signal.rs  DCT, QIM chips, luma-plane embedding, placement, resampling, decoding
    src/prng.rs         specified splitmix64-based PRNG for placement and dither
    src/error.rs        distinct internal error kinds and exit-code mapping
    src/util.rs         no-overwrite file writes, 0600 keys, passphrase from fd/stdin/prompt
    tests/              CLI integration and cross-platform fixture tests
    examples/measure.rs recovery measurement harness (Rust, self-contained)
    scripts/cwtest.py  independent stress harness (Pillow / libjpeg-turbo), used for the published table
    scripts/make_corpus.py  carrier corpus for the stress harness
    examples/make_fixtures.rs  regenerates the interop fixture set
    fixtures/v2/        interop fixture: carriers, test keys, expected message
    docs/FORMAT-v2.md   byte-level format specification
    docs/SECURITY.md    threat model and security rules
    docs/MEASUREMENTS.md measured recovery, capacity, quality, runtime

## Known limits

* Aspect-ratio changes, small-angle rotations and crops that remove most of the image are
  not recovered. Heavy sharpening or blurring beyond ~1.5 px can destroy the signal.
* The signal is a public, detectable modification of the image; Cryptwell does not hide the
  fact that data is present, and it enlarges files (texture-like noise compresses poorly).
* The format is **v2 draft**: see the open items in `docs/FORMAT-v2.md` before relying on it
  for interoperability with other implementations.

## License

MIT. Dependencies are under their own licenses (RustCrypto crates: MIT/Apache-2.0; clap: MIT/Apache-2.0;
jpeg-encoder/zune-jpeg: MIT/Apache-2.0; argon2: MIT/Apache-2.0; image: MIT/Apache-2.0).
