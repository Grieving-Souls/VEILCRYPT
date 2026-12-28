# Agent notes

## Project goal

Build Cryptwell as a Rust CLI that carries encrypted UTF-8 text in JPEG images. The sender and receiver can each decrypt with their own private key and the shared passphrase. Keep the wire format documented so future C++ and Python implementations can interoperate.

## Working rules

- Prefer readable, conventional code and clear format definitions over clever compression tricks.
- Use maintained libraries for ML-KEM, key derivation, AEAD, JPEG processing, and error correction. Do not implement cryptographic primitives from scratch.
- Keep plaintext and key material out of logs. Do not accept secrets as command-line arguments or environment variables. Use a no-echo prompt or a protected input file descriptor.
- Define explicit format versions, algorithm identifiers, length bounds, and byte order. Reject unsupported versions and parameters cleanly.
- Use fresh randomness for KEM encapsulation, salts, nonces, and locator seeds where required. Never reuse an AEAD nonce with the same key.
- Preserve UTF-8 exactly, including multi-codepoint emoji sequences.
- Treat JPEG processing as a noisy channel. Use synchronization and error correction, and report measured recovery limits. Do not claim that a raw JPEG bit can be locked against lossy recompression.
- The bootstrap locator data is public and repeated for recovery. Payload placement must not be treated as a security boundary; confidentiality comes from encryption.
- Validate image dimensions, payload sizes, key files, and all lengths before allocating large buffers or running expensive KDF work.
- Keep user errors useful without leaking secret-dependent details. Do not emit partial plaintext before AEAD authentication succeeds.
- Create private key files with restrictive permissions where supported. Avoid silently overwriting key or output files.
- Any compatibility change needs a format-version decision and fixtures for older versions.

## Initial technical direction

- Rust is the reference implementation.
- Use ML-KEM-768 for both sender and receiver key encapsulation, Argon2id for the shared passphrase, HKDF-SHA-256 for domain-separated key derivation, and a maintained AEAD library for content encryption and data-key wrapping. Freeze concrete library versions and wire parameters before format v1 is declared stable.
- Generate a random data-encryption key (DEK). Encrypt the compressed message with the DEK. Independently wrap the DEK for the sender and receiver using each recipient's ML-KEM shared secret combined with the passphrase-derived secret. Give each wrapping operation a separate nonce and authenticated recipient slot.
- Keep the signal encoder/decoder separate from the cryptographic envelope. Evaluate and document the JPEG modulation method before freezing the signal format.
- Use a repeated bootstrap containing format version, public locator seed, and bounded encoded-frame length. Derive data placement from the seed. Do not depend on decrypting payload data to locate it.
- Emoji are supported as message text. A Unicode emoji glyph by itself is not a JPEG carrier.

## Definition of done for a change

- Behavior, failure modes, and compatibility impact are documented.
- Focused automated coverage includes malformed input where relevant.
- Existing format fixtures still work, or a deliberate version change is recorded.
- Security-sensitive operations use maintained libraries and have no secret-bearing logs.
- No test or user-facing copy claims universal survival through arbitrary image transformations.
