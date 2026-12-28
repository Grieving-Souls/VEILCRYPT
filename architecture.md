# Architecture

## Overview

Cryptwell has four boundaries: CLI and file handling, an encrypted envelope, an error-resilient signal codec, and a JPEG adapter. Rust is the reference implementation. Envelope and signal formats are defined in bytes and algorithms rather than native structs so C++ and Python implementations can interoperate.

```text
Embed:   UTF-8 note -> compress -> random DEK -> AEAD-encrypt message
         -> wrap DEK for sender and receiver -> frame/ECC/interleave
         -> add public bootstrap and image signal -> encode JPEG

Extract: JPEG -> locate bootstrap -> recover signal -> deinterleave/ECC
         -> parse envelope -> unwrap DEK with either private key + passphrase
         -> authenticate/decrypt -> decompress -> validate UTF-8
```

## Components

### CLI

Owns commands, safe prompts, file paths, exit codes, and user-facing capacity and recovery messages. Commands are `keygen`, `embed`, `extract`, and `inspect`. Secrets are read from a no-echo prompt or a protected file descriptor, never required in arguments or environment variables. Key and output files are not silently overwritten; private key files use restrictive permissions where supported.

### Key and envelope layer

The sender and receiver each create an ML-KEM-768 key pair. During embedding, the sender encapsulates independently to both public keys, producing two shared secrets and two KEM ciphertexts. Argon2id derives a secret from the shared passphrase and a random salt. The implementation generates a fresh random data-encryption key (DEK) and encrypts the compressed message with a maintained AEAD. For each recipient, HKDF-SHA-256 takes the fixed-order concatenation of that recipient's KEM shared secret and the Argon2id output as input key material; its `info` value is a versioned Cryptwell label plus that recipient's identifier. Each derived wrapping key protects the DEK with a separate AEAD nonce and an authenticated recipient slot. The v1 specification must define the exact byte encoding for this input and label.

At extraction, either recipient decapsulates their KEM ciphertext with their private key, derives the same wrapping key from the passphrase, unwraps the DEK, and authenticates/decrypts the message. The other recipient's private key is not needed. Key possession does not authenticate the sender; a signature would be a separate feature.

Each DEK-wrapping operation authenticates the format version, recipient identifier, that recipient's KEM ciphertext, and KDF parameters as associated data. The content AEAD authenticates the format version, algorithm identifiers, KDF parameters, both recipient identifiers and KEM ciphertexts, message metadata, and the logical bootstrap fields (including locator seed and encoded-frame length). Do not include a wrapped-key ciphertext or tag in its own associated data. The exact AEAD, KDF labels, nonce sizes, key sizes, and byte serialization must be fixed in the format-v1 specification before a stable release. Reject unknown algorithms, excessive KDF costs, and oversized lengths before expensive work or allocation. Use maintained cryptographic libraries; do not hand-roll ML-KEM, Argon2id, HKDF, or AEAD.

### Payload framing and recovery

The encoded frame contains a format identifier, version, bounded envelope length, and envelope bytes. Apply a documented error-correcting code, then interleave symbols so clustered image damage affects separated codewords. Authenticate the complete envelope before exposing plaintext. Encryption authentication is the integrity check; an unauthenticated checksum is not a substitute.

The repeated bootstrap contains the format version, a public random locator seed, and a bounded encoded-frame length. The decoder uses it to synchronize and derive data placement before decrypting. Its logical fields are also authenticated by the content AEAD, so tampering cannot result in accepted plaintext. The locator seed is not secret and placement is not a security boundary. Payload confidentiality comes from encryption. Repeat and protect bootstrap data enough to recover within the measured profile; if it is lost or the frame cannot be corrected, extraction fails cleanly.

### JPEG signal codec

The codec decodes the source JPEG, embeds a distributed signal in image features, and writes a new JPEG. A feasibility spike must compare candidate methods, including DCT-domain modulation, under named recompression settings before the stable signal format is selected. Use synchronization pilots and repeated signal decisions; pass soft decisions to the error-correcting decoder where supported. Tune signal strength against image quality, capacity, and recovery rate.

Do not modify selected compressed-file bits and assume they survive. The bootstrap itself needs redundancy. Compression can erase signal energy, so recovery is measured by transformation profile and image dimensions and is never guaranteed for arbitrary processing.

## Format and portability

- Define integer widths, byte order, field ordering, and maximum sizes explicitly. Use little-endian for specified fixed-width integers.
- Include magic bytes, version, bounded lengths, algorithm IDs, KDF salt and parameters, per-recipient KEM ciphertext and wrapped DEK, nonces, and encrypted body.
- Do not serialize compiler structs, pointer values, native enums, or platform-specific paths.
- Store interoperability fixtures and expected outputs for every released format version.
- Emoji remain ordinary UTF-8 message content. A carrier must be an actual JPEG image; a Unicode emoji character alone has no stable pixel data to modify.

## Failure handling

Malformed image, missing bootstrap, uncorrectable signal, unsupported version, invalid parameters, wrong key or passphrase, and failed authentication are distinct internal errors. User output is concise and never includes partial plaintext. Detailed logs contain no secret data.

## Measurements

For each supported profile, measure exact-message recovery under named JPEG quality settings and repeated recompression. Record resize and crop results separately, along with capacity, runtime, memory use, and image distortion. Publish the corpus, transformation tool versions, and results. Untested transformations are not covered by robustness claims.
