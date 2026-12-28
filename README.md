# Cryptwell

Cryptwell carries an encrypted text note inside a JPEG image. The sender embeds the note with
their own public key, the receiver's public key and a shared passphrase. Either party can later
recover the exact note with **their own private key and the same passphrase**; nobody else can.

Recovery is **measured**, not promised: the balanced profile survives JPEG recompression down to
libjpeg-turbo quality 40 in the published corpus, and fails for resizing and cropping. See
[docs/MEASUREMENTS.md](docs/MEASUREMENTS.md).

## Security design

| layer | primitive |
|---|---|
| Key exchange | ML-KEM-768 (FIPS 203) via the RustCrypto `ml-kem` crate, encapsulated independently to sender and receiver |
| Passphrase | Argon2id v1.3 (64 MiB, t=3, p=1) with a per-message random salt |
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

    # 2. Sender: write the note to alice-carrier.jpg (message from stdin or --message-file)
    printf 'Meet at 18:30 👋\n' | cryptwell embed --input photo.jpg --output note.jpg \
        --sender-pub alice.key.pub --receiver-pub bob.key.pub --profile balanced

    # 3. Receiver (or sender) recovers it; wrong keys/passphrases produce no plaintext
    cryptwell extract --input note.jpg --key bob.key

    # Capacity and dimensions without decrypting anything
    cryptwell inspect --input photo.jpg

Passphrases are prompted with no echo. For scripts, pass an inherited descriptor and never put
the passphrase in arguments or environment variables:

    printf '%s\n' "$PASSPHRASE" | cryptwell extract --input note.jpg --key bob.key --passphrase-fd 0

### Profiles

| profile | step / repetition | quality (luma PSNR) | capacity 1024x1024 | measured recompression tolerance |
|---|---|---|---|---|
| `balanced` (default) | Δ64, 2x | ≈ 31–37 dB | 6 603 compressed bytes | quality ≥ 40 |
| `robust` | Δ96, 4x | ≈ 29–32 dB | 2 019 compressed bytes | quality ≥ 30 |

Capacity is checked **before** any output is written; an image that cannot carry the note is
refused with exit code 4. The envelope overhead is 2 366 bytes, so the smallest practical
carrier is about 560x560 (balanced) or 770x770 (robust).

### Exit codes

0 success · 1 usage · 2 recovery failure (no bootstrap / uncorrectable / unsupported version) ·
3 credentials (wrong key, wrong passphrase, failed authentication) · 4 capacity · 5 I/O · 6 internal.

## Layout

    src/main.rs         CLI (clap), exit codes, user messages
    src/lib.rs          embed / extract / inspect orchestration and capacity rules
    src/envelope.rs     v1 envelope: Argon2id, HKDF, ML-KEM, AEAD, DEFLATE
    src/keys.rs         ML-KEM-768 key files and fingerprint
    src/frame.rs        bootstrap, RS coding, interleaving, soft combining, dither
    src/rs.rs           systematic RS(255,k) over GF(256), errors-and-erasures decoding
    src/jpeg_signal.rs  DCT, QIM chips, placement, JPEG decode/encode
    src/prng.rs         specified splitmix64-based PRNG for placement and dither
    src/error.rs        distinct internal error kinds and exit-code mapping
    src/util.rs         no-overwrite file writes, 0600 keys, passphrase from fd
    tests/              CLI integration and cross-platform fixture tests
    examples/measure.rs recovery measurement harness
    scripts/transform.py named JPEG transformations (Pillow / libjpeg-turbo)
    fixtures/v1/        interop fixture: carriers, test keys, expected message
    docs/FORMAT-v1.md   byte-level format specification
    docs/SECURITY.md    threat model and security rules
    docs/MEASUREMENTS.md measured recovery, capacity, quality, runtime

## Reproduce the measurements

    pip install pillow            # libjpeg-turbo backed JPEG encoder
    cargo run --release --example measure -- /tmp/cw-measure docs/measurements.json

## Known limits

* Resizing, cropping, filters, screenshots and platform-specific processing can destroy the note.
* The signal is a public, detectable modification of the image; Cryptwell does not hide the fact
  that data is present.
* The format is **v1 draft**: see the open items in `docs/FORMAT-v1.md` before relying on it for
  interoperability with other implementations.

## License

MIT. Dependencies are under their own licenses (RustCrypto crates: MIT/Apache-2.0; clap: MIT/Apache-2.0;
jpeg-encoder/jpeg-decoder: MIT/Apache-2.0; argon2: MIT/Apache-2.0).
