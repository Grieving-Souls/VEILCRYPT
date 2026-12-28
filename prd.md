# Product requirements

## Product

Cryptwell is a command-line tool for carrying a private text note inside a JPEG image. The sender uses their own key pair, the receiver's public key, and a shared passphrase to embed the note. The receiver extracts it with their private key and the same passphrase. The sender can also extract it later with their own private key and that passphrase.

## Who it is for

People who want a text note to travel inside an image and want both a private key and a shared passphrase required to read it.

## User stories

- As a sender, I can encrypt a UTF-8 note for the receiver and retain the ability to decrypt it with my own private key.
- As a receiver, I can recover the note from the resulting JPEG with my private key and the shared passphrase on another computer.
- As either party, I get a clear failure when the image was altered too much, a key or passphrase is wrong, or the payload is damaged.
- As a user, I can include emoji and other Unicode text without it being changed.
- As a user, I can transfer the image and required key files between supported computers and use a compatible Cryptwell build.

## Requirements

### Functional

1. Accept `.jpg` and `.jpeg` carriers and produce a new JPEG file.
2. Support UTF-8 message input, including emoji sequences and line breaks.
3. Provide `keygen`, `embed`, `extract`, and `inspect` commands. `inspect` reports image dimensions and estimated capacity without exposing plaintext.
4. Require sender and receiver public keys plus a passphrase to embed. Require either matching private key plus that passphrase to extract.
5. Encrypt the compressed message under a fresh random data-encryption key. Store independent KEM-based wrapped copies of that key for the sender and receiver.
6. Use a versioned, language-neutral envelope with algorithm identifiers, bounded lengths, KDF salt and parameters, KEM ciphertexts, nonces, recipient slots, and authenticated ciphertext.
7. Add synchronization, interleaving, and error correction to the embedded signal. Include enough repeated bootstrap information to locate and size the encoded frame before decryption.
8. Verify authenticated encryption before returning plaintext. Wrong credentials or damaged content must produce no partial plaintext.
9. Give a capacity estimate and refuse an embed when the image cannot carry the payload at the selected robustness profile.
10. Support unattended use without placing a passphrase in process arguments or environment variables. Provide protected input through a file descriptor or equivalent.
11. Create private key files with restrictive permissions where supported and avoid silently overwriting keys or output files.

### Security and privacy

- Use ML-KEM-768 through a maintained implementation, Argon2id for the passphrase contribution, HKDF-SHA-256 for domain-separated derivation, and a maintained AEAD implementation. Freeze exact algorithms, parameters, and serialization in format v1 before calling it stable.
- Both the sender and receiver private key slots are protected by the shared passphrase. Anyone with either corresponding private key and the passphrase can decrypt.
- Key possession does not authenticate the human sender. Sender signatures are out of scope for the first release.
- Bind envelope metadata and recipient slots as authenticated data.
- Never log plaintext, passphrases, private keys, or derived keys.
- Do not describe hidden data as invisible. The bootstrap and steganographic signal may be detectable, and an image can be damaged or stripped.

### Robustness

- The first release targets JPEG recompression and must publish measured settings and recovery rates.
- Resizing, cropping, filters, screenshots, platform-specific processing, and very low quality may prevent recovery.
- “Needed bits” means redundant, synchronized signal decisions spread across image features. It does not mean locking raw JPEG bits.
- Capacity, visual quality, and compression tolerance must be documented as a tradeoff.

## Out of scope for the first release

- Guaranteed recovery from every heavy-compression service or transformation.
- Hiding data in Unicode emoji code points. Emojis are supported inside the message; a rendered emoji image is only a carrier if it is supplied as a JPEG.
- Audio, video, PNG, or arbitrary files as carriers.
- Sender identity authentication, metadata removal, or protection from traffic analysis.

## Acceptance criteria

- A fixture containing ASCII, non-Latin text, and multi-codepoint emoji round-trips exactly on supported platforms.
- Sender and receiver each decrypt the same fixture with their own private key and the shared passphrase.
- Wrong passphrase, wrong private key, corrupted frame, and failed authentication return no plaintext.
- At every advertised recompression setting, extraction yields the exact authenticated message or a clear recovery failure.
- Independent implementations can read the same versioned fixture without relying on native struct layout or host endianness.
- CLI help explains key setup, passphrase handling, output behavior, and measured robustness limits.
