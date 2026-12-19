//! Timestamp canonicality for hybrid signatures: the same shared vectors that Python checks in
//! `python/tests/test_hybrid_timestamp_vectors.py`. Both verifiers must accept exactly the same strings.

use aigov_audit::hybrid_export_signing::{
    hybrid_public_keys, sign_hybrid_export, HybridExportTrust,
};
use chrono::{TimeZone, Utc};
use serde_json::Value;

const VECTORS: &str =
    include_str!("../../contracts/fixtures/interop/hybrid-timestamp-vectors.json");
const EXPORT: &str = include_str!("../../contracts/fixtures/interop/rust-signed-export-v3.json");

#[test]
fn timestamp_vectors_sign_or_refuse_as_python_does() {
    let export: Value = serde_json::from_str(EXPORT).unwrap();
    // Same key material as the Python test: bytes(range(32)) and bytes(reversed(range(32))).
    let ed: [u8; 32] = core::array::from_fn(|i| i as u8);
    let ml: [u8; 32] = core::array::from_fn(|i| (31 - i) as u8);
    let (ed_pub, ml_pub) = hybrid_public_keys(&ed, &ml).unwrap();
    let trust = HybridExportTrust {
        issuer_id: "test-issuer".into(),
        ed25519_public_key_base64: ed_pub,
        ml_dsa_65_public_key_base64: ml_pub,
        active_from_utc: "2020-01-01T00:00:00Z".into(),
        active_until_utc: None,
        revoked: false,
    };
    let now = Utc.with_ymd_and_hms(2030, 1, 1, 0, 0, 0).unwrap();
    let fixture: Value = serde_json::from_str(VECTORS).unwrap();
    for case in fixture["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let created = case["created_at_utc"].as_str().unwrap();
        let expect = case["expect"].as_str().unwrap();
        let outcome = sign_hybrid_export(&export, &trust, "signer", created, None, &ed, &ml, now);
        match expect {
            "accept" => {
                let sig = outcome.unwrap_or_else(|e| panic!("{name}: expected accept, got {e}"));
                assert_eq!(sig.created_at_utc, created, "{name}");
            }
            "refuse" => assert!(outcome.is_err(), "{name}: expected refusal"),
            other => panic!("{name}: unknown expectation {other}"),
        }
    }
}
