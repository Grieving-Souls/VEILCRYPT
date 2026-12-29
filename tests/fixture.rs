//! Cross-platform fixture: every implementation of format v2 must recover the
//! exact fixture message from both carriers with either private key.

use cryptwell::{extract, keys, util};
use sha2::{Digest, Sha256};

const PASSPHRASE: &[u8] = b"fixture-passphrase-2026";

fn fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/v2").join(name)
}

#[test]
fn v2_fixture_round_trips_with_both_keys() {
    let expected = util::read_file(&fixture("message.txt")).unwrap();
    // Integrity of the fixture set itself.
    for line in util::read_file(&fixture("SHA256SUMS")).unwrap().split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
        let line = String::from_utf8(line.to_vec()).unwrap();
        let (sum, name) = line.split_once("  ").unwrap();
        assert_eq!(hex(&Sha256::digest(util::read_file(&fixture(name)).unwrap())), sum, "{name}");
    }

    for carrier in ["carrier-balanced.jpg", "carrier-robust.jpg"] {
        let jpeg = util::read_file(&fixture(carrier)).unwrap();
        for key in ["sender.key", "receiver.key"] {
            let (kind, private) = keys::parse(&util::read_file(&fixture(key)).unwrap()).unwrap();
            assert_eq!(kind, keys::KeyKind::Private);
            let out = extract(&jpeg, PASSPHRASE, &private).unwrap_or_else(|e| panic!("{carrier}/{key}: {e}"));
            assert_eq!(out.as_slice(), expected, "{carrier}/{key}");
        }
        // Wrong passphrase must fail without plaintext.
        let (_, private) = keys::parse(&util::read_file(&fixture("sender.key")).unwrap()).unwrap();
        assert!(extract(&jpeg, b"wrong-passphrase-xxxx", &private).is_err());
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
