//! Shared audit export v3 digest vector; the same fixture is checked by
//! `python/tests/test_audit_export_v3_shared_vector.py`.

use aigov_audit::audit_export_signing::{
    audit_export_signing_digest_v3, canonical_audit_export_signing_payload, document_digest_sha256,
};
use aigov_audit::policy_signing::kid_for_verifying_key;
use ed25519_dalek::VerifyingKey;
use serde_json::Value;

const FIXTURE: &str = include_str!("../../contracts/fixtures/audit-export-v3-digest-vectors.json");

#[test]
fn export_v3_digest_matches_shared_vector() {
    let doc: Value = serde_json::from_str(FIXTURE).expect("fixture json");
    for v in doc["vectors"].as_array().expect("vectors") {
        let name = v["name"].as_str().unwrap();
        let inp = &v["input"];
        let exp = &v["expected"];
        let pk = hex::decode(inp["public_key_hex"].as_str().unwrap()).unwrap();
        let vk = VerifyingKey::try_from(pk.as_slice()).unwrap();
        let kid = kid_for_verifying_key(&vk);
        assert_eq!(kid, exp["kid"].as_str().unwrap(), "{name}: kid");

        let export = &inp["export"];
        let payload = serde_json::to_value(canonical_audit_export_signing_payload(export)).unwrap();
        assert_eq!(payload, exp["payload"], "{name}: payload");
        assert_eq!(
            document_digest_sha256(export).unwrap(),
            exp["document_sha256"].as_str().unwrap(),
            "{name}: document digest"
        );
        let digest = audit_export_signing_digest_v3(
            export,
            inp["issuer_id"].as_str().unwrap(),
            inp["signer"].as_str().unwrap(),
            inp["created_at_utc"].as_str().unwrap(),
            inp["expires_at_utc"].as_str(),
            inp["alg"].as_str().unwrap(),
            &kid,
        )
        .unwrap();
        assert_eq!(
            digest,
            exp["digest_sha256"].as_str().unwrap(),
            "{name}: digest"
        );
    }
}
