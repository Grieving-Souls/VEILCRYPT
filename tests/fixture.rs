//! Cross-platform fixture: every implementation of format v1 must recover the
//! exact fixture message from both carriers with either private key.

use cryptwell::{extract, keys, util};
use sha2::{Digest, Sha256};

const PASSPHRASE: &[u8] = b"fixture-passphrase-2026";
const EXPECTED_SHA256: &str = "01a046c5d37429204ef4adb9208dffee1323748a6143badd063da743a90f29d2";

fn fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/v1").join(name)
}

#[test]
fn v1_fixture_round_trips_with_both_keys() {
    let expected = util::read_file(&fixture("message.txt")).unwrap();
    let digest = Sha256::digest(&expected);
    assert_eq!(hex(&digest), EXPECTED_SHA256);

    for carrier in ["carrier-balanced.jpg", "carrier-robust.jpg"] {
        let jpeg = util::read_file(&fixture(carrier)).unwrap();
        for key in ["sender.key", "receiver.key"] {
            let (kind, private) = keys::parse(&util::read_file(&fixture(key)).unwrap()).unwrap();
            assert_eq!(kind, keys::KeyKind::Private);
            let out = extract(&jpeg, PASSPHRASE, &private).unwrap_or_else(|e| panic!("{carrier}/{key}: {e}"));
            assert_eq!(out.as_slice(), expected, "{carrier}/{key}");
        }
        // Wrong passphrase must fail without plaintext.
        assert!(extract(&jpeg, b"wrong-passphrase-xxxx", &keys::parse(&util::read_file(&fixture("sender.key")).unwrap()).unwrap().1).is_err());
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
