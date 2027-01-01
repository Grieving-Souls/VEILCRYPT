# Cryptwell project plan

Cryptwell is a command-line tool for carrying an encrypted text note in a JPEG image. The sender and receiver can each recover the note with their own private key and the shared passphrase. The project must measure image recovery instead of promising that arbitrary compression will preserve a payload.

## Build sequence

1. **Set the foundation** — create a Rust CLI, safe file handling, clear errors, and a language-neutral format outline. Keep key management, envelope handling, signal coding, and JPEG processing behind separate interfaces.
2. **Prove the carrier approach** — build a small JPEG signal-codec experiment. Compare robust DCT-domain modulation methods under recompression, resize, and image-quality constraints. Choose one method and publish its expected limits before committing to a stable carrier format.
3. **Protect the message** — use ML-KEM-768, Argon2id, HKDF-SHA-256, and a maintained AEAD implementation. Generate a random data-encryption key and wrap it independently for the sender and receiver. Never implement cryptographic primitives from scratch.
4. **Add recovery coding** — frame the envelope with version and bounded lengths, then apply a documented error-correcting code and interleave symbols so clustered damage is spread across codewords.
5. **Embed in JPEGs** — decode the source image, embed a distributed signal in the selected image features, and write a new JPEG. Use a repeated synchronization/bootstrap region and a public per-payload locator seed. Do not treat individual JPEG file bits as persistent through recompression.
6. **Build the CLI flow** — implement `keygen`, `embed`, `extract`, and `inspect` commands. Support protected key files, no-echo passphrase prompts, and protected file-descriptor input for scripts.
7. **Measure and tune** — use a reproducible corpus and named transformations. Measure exact-message recovery, payload capacity, image quality, runtime, and memory use at each profile.
8. **Package** — publish the format specification, test fixtures, dependency/license list, and builds for supported platforms. Check that artifacts produced on one platform can be read on another.

## Initial release scope

- JPEG/JPG carriers and JPEG output.
- UTF-8 text, including emoji and multi-codepoint emoji sequences.
- A sender and receiver ML-KEM key pair, plus one shared passphrase.
- Recovery at explicitly advertised JPEG recompression settings, based on measured results.
- Rust reference implementation. Keep the format independent of Rust so C++ and Python implementations can follow.

## Later work

- Other carrier formats after separate feasibility and robustness work.
- Optional sender authentication using a signature scheme.
- Batch processing and additional platform packages.

## Release gates

- Sender and receiver can each decrypt using their own private key and the shared passphrase.
- Wrong credentials, damaged ciphertext, or failed authentication never produce partial plaintext.
- Cross-platform fixtures round-trip using the same documented format version.
- Compression claims list exact image transformations and measured recovery rates.
- Secrets do not appear in normal logs, temporary filenames, or process arguments.
- Key files are created with restrictive permissions where supported; output files are not silently overwritten.
- Capacity checks fail before writing an output that cannot carry the full message at the selected profile.

## Known limits

This is a robust steganographic channel, not a guarantee against every image editor or social platform. Compression, resizing, cropping, filters, and small images can destroy the signal. A public bootstrap helps the decoder find the payload but does not hide its presence. Encryption protects message contents; it does not prove who created a message. Anyone with either recipient private key and the shared passphrase can decrypt. Capacity, visual quality, and robustness trade off against one another.
