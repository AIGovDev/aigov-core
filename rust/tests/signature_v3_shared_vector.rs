//! Shared v3 digest vector: the same fixture is checked by the Python test
//! `python/tests/test_signature_v3_shared_vector.py`.

use aigov_audit::canonical_json::canonical_json_bytes;
use aigov_audit::policy_signing::{
    kid_for_verifying_key, policy_signature_digest_v3, require_canonical_timestamp,
};
use ed25519_dalek::VerifyingKey;
use serde_json::{json, Value};

const FIXTURE: &str = include_str!("../../contracts/fixtures/signature-v3-digest-vectors.json");

#[test]
fn v3_digest_matches_shared_vector() {
    let doc: Value = serde_json::from_str(FIXTURE).expect("fixture json");
    for v in doc["vectors"].as_array().expect("vectors") {
        let name = v["name"].as_str().unwrap();
        let inp = &v["input"];
        let pk_bytes = hex::decode(inp["public_key_hex"].as_str().unwrap()).expect("hex");
        let vk = VerifyingKey::try_from(pk_bytes.as_slice()).expect("ed25519 key");
        let kid = kid_for_verifying_key(&vk);
        assert_eq!(kid, v["expected"]["kid"].as_str().unwrap(), "{name}: kid");

        let expires = inp["expires_at_utc"].as_str();
        let fields = json!({
            "payload_version": 3,
            "alg": inp["alg"],
            "kid": kid,
            "policy_digest_sha256": inp["policy_digest_sha256"],
            "issuer_id": inp["issuer_id"],
            "signer": inp["signer"],
            "created_at_utc": inp["created_at_utc"],
            "expires_at_utc": inp["expires_at_utc"],
        });
        let payload = String::from_utf8(canonical_json_bytes(&fields)).expect("utf8");
        assert_eq!(
            payload,
            v["expected"]["canonical_payload"].as_str().unwrap(),
            "{name}: payload"
        );

        let digest = policy_signature_digest_v3(
            inp["policy_digest_sha256"].as_str().unwrap(),
            inp["issuer_id"].as_str().unwrap(),
            inp["signer"].as_str().unwrap(),
            inp["created_at_utc"].as_str().unwrap(),
            expires,
            inp["alg"].as_str().unwrap(),
            &kid,
        );
        assert_eq!(
            digest,
            v["expected"]["digest_sha256"].as_str().unwrap(),
            "{name}: digest"
        );
    }
}

#[test]
fn non_canonical_timestamps_are_rejected() {
    let doc: Value = serde_json::from_str(FIXTURE).expect("fixture json");
    for raw in doc["rejected_timestamps"].as_array().unwrap() {
        let s = raw.as_str().unwrap();
        assert!(
            require_canonical_timestamp(s, "created_at_utc").is_err(),
            "{s} must be rejected"
        );
    }
    assert!(require_canonical_timestamp("2026-01-01T00:00:00Z", "created_at_utc").is_ok());
}
