//! Pin the legacy v3 allowlist. Hybrid exports use a separate verifier.

use aigov_audit::policy_signing::{ALG_ED25519, ALLOWED_SIGNATURE_ALGS};

#[test]
fn only_ed25519_is_accepted() {
    assert_eq!(ALG_ED25519, "Ed25519");
    assert_eq!(ALLOWED_SIGNATURE_ALGS, &["Ed25519"]);
}

#[test]
fn no_post_quantum_name_is_accepted() {
    const PQC: [&str; 7] = [
        "ml-dsa",
        "ml-kem",
        "slh-dsa",
        "dilithium",
        "kyber",
        "falcon",
        "sphincs",
    ];
    for alg in ALLOWED_SIGNATURE_ALGS {
        let lower = alg.to_ascii_lowercase();
        for name in PQC {
            assert!(
                !lower.contains(name),
                "{alg:?} looks post-quantum; update the PQC documentation first"
            );
        }
    }
}
