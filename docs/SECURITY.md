# Security policy and threat model

## What Cryptwell guarantees

1. **Confidentiality with two factors.** Reading a note requires one of the two ML-KEM-768
   private keys **and** the shared passphrase. The content key is a fresh random DEK; it is
   wrapped once per recipient under HKDF(kem_secret ‖ Argon2id(passphrase)).
2. **Integrity before plaintext.** Both AEADs (DEK wrap and content) must verify before any
   plaintext is produced. Associated data covers the header, the recipient slot, both KEM
   ciphertexts and the public bootstrap fields (version, profile, frame length, locator seed).
   A modified image, a wrong key or a wrong passphrase yields an error and no output.
3. **No secret leakage through the CLI.** Passphrases come from a no-echo prompt or an inherited
   file descriptor, never from arguments or environment variables. Logs contain no plaintext,
   passphrases or keys. Private key files are created with mode 0600 and are zeroized in memory
   where practical (`zeroize`).
4. **Bounded work before allocation.** Lengths, algorithm identifiers and KDF costs are validated
   before any expensive operation; decompression is bounded by the declared message length.
5. **Maintained cryptography only.** ML-KEM, Argon2id, HKDF-SHA-256 and ChaCha20-Poly1305 come
   from RustCrypto crates; no primitive is implemented in this repository. Reed–Solomon coding is
   not a security primitive and is implemented here with property tests.

## What Cryptwell does not guarantee

* **Sender authentication.** Anybody who knows both public keys and the passphrase can create a
  carrier that opens with those keys. Key possession proves nothing about who embedded the note.
* **Invisibility.** The bootstrap is public and the QIM signal changes the image measurably
  (≈ 28–36 dB luma PSNR on photographs; documents and flat images get a faint texture and a
  slightly darker "paper"). An observer can tell that a carrier carries a Cryptwell payload and
  can read the version, profile, grid size, repetition, frame length and seed. They cannot read
  the note.
* **Survival under arbitrary processing.** Only the transformations in
  `docs/MEASUREMENTS.md` are measured. Resizing, block-aligned crops, padding, rotation, flips,
  recompression and moderate filtering are recovered; crops that are not a multiple of 8 pixels,
  aspect-ratio changes, small-angle rotation and heavy sharpening or blur are not.
* **Forward secrecy or revocation.** A passphrase shared once stays valid for every carrier made
  with it; rotate the passphrase and key pairs for new traffic.
* **Traffic analysis resistance, metadata removal, or protection against deletion** of the
  signal by a recompressing service.

## Reporting

Report suspected vulnerabilities privately to the maintainers instead of opening a public issue.
Include the commit, the command used and a carrier that demonstrates the problem if possible.
