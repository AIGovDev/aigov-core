//! Cryptographic regression tests: one flipped bit in an otherwise valid signature must be refused
//! by the cryptographic verification step itself.
//!
//! Each corrupted signature keeps its encoding and length, so schema and length checks pass. The
//! assertion is therefore on the exact verification message, which the code emits only after the
//! signature has been parsed and checked. Any other message would mean the test proved nothing
//! about the cryptography.

use aigov_audit::hybrid_export_signing::{
    hybrid_public_keys, sign_hybrid_export, verify_hybrid_export, HybridExportSignature,
    HybridExportTrust,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{TimeZone, Utc};
use serde_json::Value;

const EXPORT: &str = include_str!("../../contracts/fixtures/interop/rust-signed-export-v3.json");

struct Fixture {
    export: Value,
    trust: HybridExportTrust,
    sig: HybridExportSignature,
    now: chrono::DateTime<Utc>,
}

fn fixture() -> Fixture {
    let export: Value = serde_json::from_str(EXPORT).unwrap();
    let ed: [u8; 32] = core::array::from_fn(|i| 0x5a ^ i as u8);
    let ml: [u8; 32] = core::array::from_fn(|i| 0xa5 ^ i as u8);
    let (ed_pub, ml_pub) = hybrid_public_keys(&ed, &ml).unwrap();
    let trust = HybridExportTrust {
        issuer_id: "bitflip-issuer".into(),
        ed25519_public_key_base64: ed_pub,
        ml_dsa_65_public_key_base64: ml_pub,
        active_from_utc: "2020-01-01T00:00:00Z".into(),
        active_until_utc: None,
        revoked: false,
    };
    let now = Utc.with_ymd_and_hms(2030, 1, 1, 0, 0, 0).unwrap();
    let sig = sign_hybrid_export(
        &export,
        &trust,
        "signer",
        "2029-12-31T00:00:00Z",
        None,
        &ed,
        &ml,
        now,
    )
    .unwrap();
    Fixture {
        export,
        trust,
        sig,
        now,
    }
}

fn flip_bit(encoded: &str, byte: usize, bit: u8) -> String {
    let mut raw = STANDARD.decode(encoded).unwrap();
    raw[byte] ^= 1 << bit;
    STANDARD.encode(raw)
}

#[test]
fn valid_signature_verifies_before_any_corruption() {
    let f = fixture();
    verify_hybrid_export(&f.export, &f.sig, &f.trust, f.now).unwrap();
}

#[test]
fn one_flipped_bit_in_a_valid_ed25519_signature_fails_at_ed25519_verification() {
    let f = fixture();
    // First and last bytes of R, first and last bytes of S, both low and high bits.
    for (byte, bit) in [
        (0, 0),
        (0, 7),
        (31, 0),
        (31, 7),
        (32, 0),
        (32, 7),
        (63, 0),
        (63, 7),
    ] {
        let mut bad = f.sig.clone();
        bad.ed25519_signature_base64 = flip_bit(&f.sig.ed25519_signature_base64, byte, bit);
        assert_ne!(bad.ed25519_signature_base64, f.sig.ed25519_signature_base64);
        let err = verify_hybrid_export(&f.export, &bad, &f.trust, f.now)
            .expect_err(&format!("Ed25519 byte {byte} bit {bit} must be refused"));
        assert_eq!(err, "Ed25519 verification failed", "byte {byte} bit {bit}");
    }
}

#[test]
fn one_flipped_bit_in_a_valid_ml_dsa_65_signature_fails_at_ml_dsa_verification() {
    let f = fixture();
    // The Ed25519 signature is untouched, so the failure can only come from the ML-DSA check.
    // First, middle and last bytes of the 3309-byte signature.
    for (byte, bit) in [(0, 0), (0, 7), (1, 0), (1000, 3), (3308, 0), (3308, 7)] {
        let mut bad = f.sig.clone();
        bad.ml_dsa_65_signature_base64 = flip_bit(&f.sig.ml_dsa_65_signature_base64, byte, bit);
        assert_ne!(
            bad.ml_dsa_65_signature_base64,
            f.sig.ml_dsa_65_signature_base64
        );
        let err = verify_hybrid_export(&f.export, &bad, &f.trust, f.now)
            .expect_err(&format!("ML-DSA-65 byte {byte} bit {bit} must be refused"));
        assert_eq!(
            err, "ML-DSA-65 verification failed",
            "byte {byte} bit {bit}"
        );
    }
}
