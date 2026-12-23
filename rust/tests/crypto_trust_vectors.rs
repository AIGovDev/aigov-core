//! Shared-vector and registry-parity tests for `aigov_audit::crypto_trust`.
//! The same vectors and registry are checked by `python/tests/test_crypto_trust_reference.py`.

use aigov_audit::crypto_trust::{
    load_trust, verify_envelope_with_key_time, Reason, PROFILES, PURPOSES,
};
use chrono::{DateTime, Utc};
use serde_json::Value;

const VECTORS: &str = include_str!("../../contracts/crypto-trust/vectors.json");
const REGISTRY: &str = include_str!("../../contracts/crypto-trust/registry.json");

/// Number of shared cases. Changing it is a deliberate contract change, made in both languages.
const EXPECTED_CASES: usize = 50;

fn vectors() -> Value {
    serde_json::from_str(VECTORS).expect("vectors.json parses")
}

#[test]
fn registry_constants_match_the_contract() {
    let registry: Value = serde_json::from_str(REGISTRY).expect("registry.json parses");
    let purposes = registry["purposes"].as_object().expect("purposes object");
    assert_eq!(purposes.len(), PURPOSES.len(), "purpose count drift");
    for (name, domain) in PURPOSES {
        assert_eq!(
            purposes[*name]["domain"].as_str(),
            Some(*domain),
            "domain drift for {name}"
        );
    }
    let profiles = registry["profiles"].as_object().expect("profiles object");
    assert_eq!(profiles.len(), PROFILES.len(), "profile count drift");
    for spec in PROFILES {
        let contract = &profiles[spec.name];
        let sigs: Vec<&str> = contract["signatures"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(
            sigs, spec.signatures,
            "signature set drift for {}",
            spec.name
        );
        assert_eq!(
            contract["public_key_bytes"]["ed25519"],
            spec.ed25519_public_len
        );
        assert_eq!(
            contract["public_key_bytes"]["ml_dsa_65"],
            spec.ml_dsa_65_public_len
        );
        assert_eq!(
            contract["signature_bytes"]["ed25519"],
            spec.ed25519_signature_len
        );
        assert_eq!(
            contract["signature_bytes"]["ml_dsa_65"],
            spec.ml_dsa_65_signature_len
        );
    }
}

#[test]
fn every_shared_vector_returns_its_expected_reason() {
    let doc = vectors();
    let cases = doc["cases"].as_array().expect("cases");
    assert_eq!(cases.len(), EXPECTED_CASES, "vector count changed");
    let trust = load_trust(&doc["trust"]).expect("shared trust file loads");
    let now: DateTime<Utc> = doc["now"].as_str().unwrap().parse().unwrap();
    let mut failures = Vec::new();
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let allowed: Vec<&str> = case["allowed_profiles"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        let bundle = case["policy_bundle_digest"].as_str();
        let key_time = (case["key_time"].as_str() == Some("now")).then_some(now);
        let reason = verify_envelope_with_key_time(
            &case["envelope"],
            &case["payload"],
            &trust,
            now,
            &allowed,
            bundle,
            key_time,
        );
        let expected = case["expect"].as_str().unwrap();
        if reason.as_str() != expected {
            failures.push(format!(
                "{name}: expected {expected}, got {}",
                reason.as_str()
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "vector mismatches:\n{}",
        failures.join("\n")
    );
}

#[test]
fn every_refusal_reason_is_exercised_by_a_vector() {
    let doc = vectors();
    let seen: std::collections::BTreeSet<String> = doc["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["expect"].as_str().unwrap().to_string())
        .collect();
    for reason in [
        Reason::Malformed,
        Reason::UnknownProfile,
        Reason::ProfileNotAllowed,
        Reason::UnknownPurpose,
        Reason::DomainMismatch,
        Reason::UnknownIssuer,
        Reason::KidMismatch,
        Reason::NoKeyForPurpose,
        Reason::KeyNotYetActive,
        Reason::KeyExpired,
        Reason::KeyRevoked,
        Reason::NotYetValid,
        Reason::SignatureExpired,
        Reason::PayloadDigestMismatch,
        Reason::PolicyDigestMismatch,
        Reason::SignatureMissing,
        Reason::Ed25519Invalid,
        Reason::MlDsa65Invalid,
    ] {
        assert!(
            seen.contains(reason.as_str()),
            "no vector for {}",
            reason.as_str()
        );
    }
}
