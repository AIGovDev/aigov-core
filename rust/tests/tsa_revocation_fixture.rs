//! Shared TSA policy and revocation fixture, also checked by python/tests/test_tsa_revocation_fixture.py.
//! The fixture is a test PKI (contracts/fixtures/tsa-revocation), not a production trust root or CRL source.

use aigov_audit::rfc3161::verify_signature_timestamp;
use base64::Engine;
use serde_json::Value;
use std::path::PathBuf;

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../contracts/fixtures/tsa-revocation")
}

#[test]
fn shared_scenarios_match_expected_statuses() {
    let dir = fixture_dir();
    let manifest: Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("manifest.json")).unwrap()).unwrap();
    let sig = manifest["signature_value_b64"].as_str().unwrap();
    let default_policy = manifest["expected_policy_oid"].as_str().unwrap();
    for sc in manifest["scenarios"].as_array().unwrap() {
        let name = sc["name"].as_str().unwrap();
        let token_name = sc["token"].as_str().unwrap();
        let nonce = manifest["tokens"][token_name]["nonce"].as_u64().unwrap();
        let token_b64 = base64::engine::general_purpose::STANDARD
            .encode(std::fs::read(dir.join(token_name)).unwrap());
        let expected_policy = sc
            .get("expected_policy_oid")
            .and_then(|v| v.as_str())
            .unwrap_or(default_policy);
        let crls: Vec<PathBuf> = sc["crls"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| dir.join(c.as_str().unwrap()))
            .collect();
        let r = verify_signature_timestamp(
            sig,
            &token_b64,
            nonce,
            &dir.join("ca.pem"),
            None,
            Some(expected_policy),
            &crls,
        );
        assert_eq!(
            r.policy_status,
            sc["expected_policy"].as_str().unwrap(),
            "{name}: policy ({})",
            r.reason
        );
        assert_eq!(
            r.revocation_status,
            sc["expected_revocation"].as_str().unwrap(),
            "{name}: revocation ({})",
            r.reason
        );
        assert_eq!(
            r.time_trust(),
            sc["expected_time_trust"].as_str().unwrap(),
            "{name}: trust ({})",
            r.reason
        );
        let expect_verified = matches!(
            sc["expected_time_trust"].as_str().unwrap(),
            "verified" | "partially_verified"
        );
        assert_eq!(r.verified(), expect_verified, "{name}: verified flag");
    }
}
