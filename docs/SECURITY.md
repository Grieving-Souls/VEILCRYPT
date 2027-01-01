# Security policy and threat model

This policy describes official VeilCrypt version 2 (release v1.0.0), using carrier format v3.

## What VeilCrypt guarantees

1. **Confidentiality with two factors.** Reading a note requires one of the two ML-KEM-768
   private keys **and** the shared passphrase. The content key is a fresh random DEK. It is
   wrapped for the receiver under `HKDF(kem_secret ‖ Argon2id(passphrase))`, and for the sender
   under `HKDF(SHA-256(sender_private_key) ‖ Argon2id(passphrase))`. The sender's slot carries no
   KEM ciphertext; only the holder of the sender's private key can derive its wrapping key, and
   the passphrase is still required.
2. **Integrity before plaintext.** Both AEADs (DEK wrap and content) must verify before any
   plaintext is produced. Associated data covers the header, the KEM ciphertext, the recipient
   slot and the public bootstrap fields (version, profile, mode, code, grid size, repetition,
   frame length, locator seed). A modified image, a wrong key or a wrong passphrase yields an
   error and no output.
3. **No secret leakage through the CLI.** Passphrases come from a no-echo prompt or an inherited
   file descriptor, never from arguments or environment variables. Logs contain no plaintext,
   passphrases or keys. Private key files and recovered-text output files are created with mode
   0600. Key-file buffers and ML-KEM secret keys are zeroized after use (`zeroize`). The TUI
   sends passphrases to its child CLI through an anonymous pipe, masks their input, and clears
   retained secret fields when an operation starts or the form closes. Forced file replacement
   removes the old directory entry and creates a new file atomically with `create_new`; it never
   follows an existing symlink to overwrite its target.
4. **Bounded work before allocation.** Lengths, algorithm identifiers and KDF costs are validated
   before any expensive operation; decompression is bounded by the declared message length.
   Message input is limited to 1 MiB before allocation/compression, and PNG/WebP dimensions are
   checked from the header before pixel decoding. Erasure positions are indexed by direct lookup
   during frame decoding, so crafted low-coverage frames do not trigger quadratic scanning.
   Reading the sender's slot requires only a hash and one HKDF; the receiver's slot requires one
   ML-KEM decapsulation. One Argon2id pass serves both slots. Geometric recovery has a wall-clock
   search budget even when no bootstrap is found at identity orientation.
5. **Maintained cryptography only.** ML-KEM, Argon2id, HKDF-SHA-256 and ChaCha20-Poly1305 come
   from RustCrypto crates; no primitive is implemented in this repository. Reed–Solomon coding is
   not a security primitive and is implemented here with property tests.

## Design notes on the sender slot

The 0.x envelope encapsulated to both parties, which cost 1 088 extra bytes per carrier. Every
byte is a chip in the image, so 1.0.0 replaces the sender's ciphertext with a key derived from
the sender's private key. The construction `HKDF(ikm = H(sk) ‖ argon, salt = message salt,
info = "VeilCrypt v2 DEK wrap slot 0")` has the properties the design needs:

* the hash of a 2 400-byte ML-KEM private key is unpredictable to anyone without the key, so the
  sender's slot is as hard to open as the private key;
* the Argon2id output is per message (random salt), so the slot key differs for every carrier and
  a compromised DEK reveals nothing about the private key (HKDF is one-way);
* the private key bytes are hashed, never used in an algebraic operation, so no KEM structure is
  exposed.

This is a non-standard construction; it has not been independently reviewed. An implementation
that must keep the two-ciphertext envelope can do so at the cost of 1 088 bytes of capacity.

## What VeilCrypt does not guarantee

* **Sender authentication.** Embedding now requires the sender's private key, which binds a
  carrier to a key holder, but it is not a signature and proves nothing about who holds the key.
* **Invisibility to analysis.** The bootstrap is public and the QIM signal changes the image
  measurably even though the change stays inside the texture-masking limits of the human visual
  system (≈ 41 dB PSNR on photographs; flat regions untouched). An observer with the original
  image can tell that a carrier carries a VeilCrypt payload and can read the version, profile,
  coverage, code, repetition, frame length and seed. They cannot read the note.
* **Survival under arbitrary processing.** Only the transformations in
  `docs/MEASUREMENTS.md` are measured. The invisible profile reliably survives recompression to
  JPEG quality 50, PNG and grayscale round trips, rotation, flips and padding; small resizes,
  75 % resizing, block-aligned crops and 0.5 px blur are carrier dependent; WebP transcoding,
  quality 35 and below, 50 % resizing, blur of 1 px or more, non-block-aligned crops and
  sharpening are not recovered. The strong profile survives more transforms but is visible.
* **Forward secrecy or revocation.** A passphrase shared once stays valid for every carrier made
  with it; rotate the passphrase and key pairs for new traffic.
* **Traffic analysis resistance, metadata removal, or protection against deletion** of the
  signal by a recompressing service.

## Reporting

Report suspected vulnerabilities privately to the maintainers of the repository you obtained
this source from; do not open a public issue with exploit details.
