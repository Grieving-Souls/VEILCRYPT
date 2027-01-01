# VeilCrypt

VeilCrypt carries an encrypted text note inside a photograph with no visible change to the
image. The sender embeds the note with their own private key, the receiver's public key and a
shared passphrase; either party later recovers the exact note with **their own private key and
the same passphrase**, and nobody else can.

The carrier is a normal JPEG or PNG. Recovery after recompression, resizing, cropping, rotation
and filters is **measured**, not promised (see [docs/MEASUREMENTS.md](docs/MEASUREMENTS.md)),
and every carrier is verified by reading it back before it is written.

## Official Version 2 (release v1.0.0; format v3)

Version 0.2.0 (Cryptwell) was robust but easy to spot: it modified every 8x8 block of the image,
shifted white paper to grey and added a visible crosshatch grain to skies and walls. Official VeilCrypt
version 2, released as v1.0.0, redesigns the signal layer around **perceptual gating**:

* **Chips only where the image hides them.** A block carries data only when its own texture
  (the energy of the AC coefficients the chips never touch) is at least a fixed gate. The
  bootstrap records what share of blocks passed, and the reader ranks blocks the same way, so
  the gate survives blur, resizing and recompression. Flat sky, paper, walls and smooth skin
  are left exactly as they were. On real photographs the flat regions of a carrier measure
  68–83 dB PSNR (effectively identical), whole-image PSNR is 41–42 dB and SSIM 0.98–0.99,
  against 24–32 dB and visible grain for 0.2.0.
* **No DC shift, no contrast compression.** White stays white.
* **One byte per block, erasure-tolerant coding.** Each coded byte lives in the eight payload
  slots of one block; the embedder measures exactly which blocks the reader will see and picks
  the Reed–Solomon rate and the number of copies so that skipped blocks cost erasures, never
  errors.
* **Smaller envelope.** One ML-KEM-768 ciphertext (receiver) instead of two; the sender's copy of
  the key is derived from the sender's private key and the passphrase. The fixed overhead drops
  from 2 366 to 1 278 bytes, which is what makes the gated capacity work.
* **PNG output.** PNG stores the carrier losslessly after embedding; `--format jpg` re-encodes at
  quality 97. The CLI defaults to PNG to avoid an additional lossy encode. The input may be JPEG,
  PNG or WebP.

## Security design

| layer | primitive |
|---|---|
| Key exchange | ML-KEM-768 (FIPS 203) via the RustCrypto `ml-kem` crate, encapsulated to the receiver |
| Sender's access | wrapping key derived from `HKDF(SHA-256(sender private key) ‖ Argon2id(passphrase))`; the sender needs no KEM ciphertext |
| Passphrase | Argon2id v1.3 (64 MiB, t=3, p=1) with a per-message random salt; a header may ask for less work, never more |
| Key derivation | HKDF-SHA-256 over `secret ‖ argon2id` with a versioned, slot-bound label |
| Content encryption | ChaCha20-Poly1305 (RFC 8439) under a fresh random 256-bit DEK |
| DEK wrapping | one ChaCha20-Poly1305 wrapping per recipient slot |
| Compression | DEFLATE before encryption |
| Integrity | AEAD over header, KEM ciphertext, recipient slot and the public bootstrap fields |

Key possession does **not** authenticate the sender. Anyone holding either private key and the
passphrase can read the message. The presence of hidden data is detectable by statistical
analysis even though it is not visible; VeilCrypt does not claim otherwise.

## Install / build

    cargo build --release            # binaries: target/release/cry, crytui, veilcrypt
    cargo test --release            # unit, end-to-end, CLI and fixture tests

## Usage

See the detailed [usage guide](docs/USAGE.md) for step-by-step instructions for `cry` and
`crytui`, including key creation hints, profiles, passphrase input and scripting.

    # 1. Both parties create a key pair (private file mode 0600, *.pub is shared)
    cry keygen --out alice.key
    cry keygen --out bob.key

    # 2. Sender: write the note into a carrier (message from stdin or --message-file).
    #    Output defaults to lossless PNG; use --format jpg for a smaller JPEG carrier.
    cry embed --input photo.jpg --output note.png --message-file message.txt \
        --sender-key alice.key --receiver-pub bob.key.pub --profile whatsapp

    # 3. Receiver (or sender) recovers it; wrong keys/passphrases produce no plaintext
    cry extract --input note.png --key bob.key

    # Capacity and dimensions without decrypting anything
    cry inspect --input photo.jpg

    # Interactive terminal menu
    crytui

The interface follows the CRY design: arrow keys move between menu actions, `1`–`4`
open an action, and `5` / `q` exits. In a form, `Tab` / `Shift+Tab` move through fields,
`Left` / `Right` change selectors or move the text cursor, and `Enter` runs the action.
`Esc` returns to the menu; after an operation finishes, `Enter` also returns. Mouse users
can select menu cards, focus fields, and use the action buttons. Forms scroll narrow
terminals to keep the active field visible.

Embedding asks for passphrase confirmation. Passphrases are masked, sent to the CLI over
an anonymous pipe (never argv or environment variables), and cleared from UI memory when
the operation starts or the form closes. Recovered text written by `cry extract --out`
is created with private mode `0600` on Unix.

Passphrases are prompted with no echo. When stdin is not a terminal (scripts, pipes) the
passphrase is read as one line from stdin:

    printf '%s\n' "$PASSPHRASE" | cry extract --input note.png --key bob.key

`--passphrase-fd N` reads the passphrase from an inherited descriptor instead. Never put the
passphrase in arguments or environment variables.

### Profiles

| profile | how it places chips | quality (1024² photo) | use it for |
|---|---|---|---|
| `invisible` (default) | only the most textured blocks (energy ≥ 1 500 in the untouched AC coefficients) | PSNR 41–42 dB, SSIM ≥ 0.98, flat regions unchanged | photographs and textured images |
| `strong` | every block, with DC headroom and contrast compression (0.2.0 behaviour) | PSNR 17–32 dB, grain visible in flat areas | documents, screenshots, flat or very smooth images |
| `whatsapp` | perceptually gated, four repeats, slightly larger chip step | not yet benchmarked | experimental higher-redundancy mode for lossy messaging-app transcodes |

The invisible profile refuses images that are too smooth to carry the note invisibly (exit
code 4) instead of becoming visible; use `--profile strong` or a larger, more textured image
there. The CLI defaults to lossless PNG output, avoiding an extra JPEG encode; use `--format jpg`
when a smaller carrier matters more than retaining that extra image quality. Capacity is checked before anything expensive runs. The envelope overhead is 1 278 bytes;
a 1024x1024 photograph typically carries a note of a few hundred compressed bytes, and larger
photographs proportionally more.

### Exit codes

0 success · 1 usage · 2 recovery failure (no bootstrap / uncorrectable / unsupported version) ·
3 credentials (wrong key, wrong passphrase, failed authentication) · 4 capacity or verification
failure · 5 I/O · 6 internal.

## Layout

    src/main.rs         CLI (clap), exit codes, user messages
    src/tui.rs          CRY terminal UI, forms, operation worker and passphrase pipe
    src/lib.rs          embed / extract / inspect, read-back verification, geometric search, planning
    src/envelope.rs     v2 envelope: Argon2id, HKDF, ML-KEM, AEAD, DEFLATE
    src/keys.rs         ML-KEM-768 key files and fingerprint
    src/frame.rs        bootstrap, RS coding with adaptive rate, block-aligned bytes, dither
    src/rs.rs           systematic RS(255,k) over GF(256), errors-and-erasures decoding
    src/jpeg_signal.rs  DCT, QIM chips, perceptual gate, luma-plane embedding, resampling, decoding
    src/prng.rs         specified splitmix64-based PRNG for placement and dither
    tests/              CLI integration and cross-platform fixture tests
    examples/make_fixtures.rs  regenerates the interop fixture set
    fixtures/v3/        interop fixture: carriers (JPEG, PNG, strong), test keys, expected message
    scripts/cwtest.py   independent stress harness (Pillow / libjpeg-turbo)
    scripts/vcquality.py  quality probe (PSNR, SSIM, flat-region PSNR, colour shift)
    docs/FORMAT-v3.md   byte-level format specification
    docs/SECURITY.md    threat model and security rules
    docs/MEASUREMENTS.md measured quality, recovery, capacity, runtime

## Graph interleaving and WhatsApp mode

New embeds use a keyed graph-walk permutation for payload block placement and a keyed permutation
of the eight bit-to-DCT-slot assignments. The mapping is selected by a bootstrap mode bit; legacy
v3 carriers continue to use their original block walk and identity bit-slot mapping, and remain
readable. Reed–Solomon coding and repeated chips are retained. The `whatsapp`
profile increases repetition to four and slightly raises the chip step while keeping perceptual
gating, trading capacity for a better chance after lossy transcoding. This is experimental: WhatsApp
may resize, crop, recompress, or otherwise transform images, and no profile guarantees recovery.
For the best chance of preserving the carrier, send it as a document rather than as a photo.

`cry` is the short CLI name; `veilcrypt` remains available for compatibility. `crytui` opens the
interactive terminal menu.

## Known limits

* The invisible profile trades robustness for invisibility. It reliably survives recompression
  to JPEG quality 50 and above, PNG and grayscale round trips, rotation, flipping, padding and
  mild noise. Small resizes, 75 % resizing, block-aligned crops and 0.5 px blur are marginal
  (carrier dependent); WebP transcoding, quality 35 and below, 50 % resizing, crops that are
  not a multiple of 8 pixels, 1 px blur and sharpening are not recovered. The `strong` profile
  survives more (recompression to quality 30, WebP, 75 % resizing, 0.5 px blur) but is visible.
  See `docs/MEASUREMENTS.md` for the measured table.
* Very smooth images (a portrait with a blurred background, a plain screenshot) may not have
  enough texture at 1024x1024; the tool says so instead of degrading the picture.
* Aspect-ratio changes, small-angle rotations and crops that remove most of the image are not
  recovered.
* The format is **v3**: see `docs/FORMAT-v3.md` before relying on it for interoperability with
  other implementations.

## License

MIT. Dependencies are under their own licenses (RustCrypto crates: MIT/Apache-2.0; clap: MIT/Apache-2.0;
jpeg-encoder/zune-jpeg: MIT/Apache-2.0; argon2: MIT/Apache-2.0; image: MIT/Apache-2.0).
