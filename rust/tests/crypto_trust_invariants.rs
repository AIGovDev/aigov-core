//! Security invariants of `aigov_audit::crypto_trust` that are not only shared vectors:
//! signing round trips, scoped signing, canonical JSON and the trust-file parser.

use aigov_audit::crypto_trust::{
    load_trust, payload_digest, public_keys_for_seeds, sign_envelope, verify_envelope, Reason,
    SignRequest,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{DateTime, Utc};
use serde_json::{json, Value};

const VECTORS: &str = include_str!("../../contracts/crypto-trust/vectors.json");

const ED_SEED: [u8; 32] = [7; 32];
const ML_SEED: [u8; 32] = [9; 32];

fn now() -> DateTime<Utc> {
    "2030-01-01T00:00:00Z".parse().unwrap()
}

/// A trust file holding exactly the key pair from the seeds above, scoped to `purposes`.
fn trust_for(purposes: &[&str], revoked_at: Option<&str>) -> Value {
    let (ed, ml) = public_keys_for_seeds(&ED_SEED, &ML_SEED).unwrap();
    json!({
        "schema": "aigov.crypto_trust.v2",
        "issuers": [{
            "issuer_id": "rt-issuer",
            "keys": [{
                "profile": "hybrid-v1",
                "ed25519_public_key_base64": STANDARD.encode(ed),
                "ml_dsa_65_public_key_base64": STANDARD.encode(ml),
                "purposes": purposes,
                "active_from_utc": "2020-01-01T00:00:00Z",
                "active_until_utc": null,
                "revoked_at_utc": revoked_at,
            }]
        }]
    })
}

fn sign(purpose: &str, payload: &Value, trust: &Value) -> Result<Value, String> {
    let store = load_trust(trust).map_err(|e| e.reason.as_str().to_string())?;
    sign_envelope(&SignRequest {
        purpose,
        issuer_id: "rt-issuer",
        signer: "rust-test",
        created_at_utc: "2029-12-31T00:00:00Z",
        expires_at_utc: None,
        payload,
        ed25519_seed: &ED_SEED,
        ml_dsa_65_seed: &ML_SEED,
        trust: &store,
        now: now(),
        profile: "hybrid-v1",
        policy_bundle_digest: if purpose == "policy_bundle" {
            Some(BUNDLE)
        } else {
            None
        },
    })
    .map_err(|e| e.reason.as_str().to_string())
}

const BUNDLE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn check(env: &Value, payload: &Value, purpose_bundle: Option<&str>, trust: &Value) -> Reason {
    let store = load_trust(trust).unwrap();
    verify_envelope(env, payload, &store, now(), &["hybrid-v1"], purpose_bundle)
}

#[test]
fn rust_round_trip_verifies_and_tampering_is_refused() {
    let trust = trust_for(&["policy_bundle"], None);
    let payload = json!({"policy": "p", "limit": 3});
    let env = sign("policy_bundle", &payload, &trust).expect("signs");
    assert_eq!(check(&env, &payload, Some(BUNDLE), &trust), Reason::Ok);

    let mut tampered = env.clone();
    tampered["signer"] = json!("someone-else");
    assert_eq!(
        check(&tampered, &payload, Some(BUNDLE), &trust),
        Reason::Ed25519Invalid
    );
    assert_eq!(
        check(&env, &json!({"policy": "q"}), Some(BUNDLE), &trust),
        Reason::PayloadDigestMismatch
    );
}

#[test]
fn signing_refuses_a_key_outside_its_purpose() {
    let trust = trust_for(&["ledger_checkpoint"], None);
    assert_eq!(
        sign("policy_bundle", &json!({}), &trust).unwrap_err(),
        "no_key_for_purpose"
    );
}

#[test]
fn signing_refuses_a_revoked_key_at_creation_time() {
    let trust = trust_for(&["policy_bundle"], Some("2029-06-01T00:00:00Z"));
    assert_eq!(
        sign("policy_bundle", &json!({}), &trust).unwrap_err(),
        "key_revoked"
    );
}

#[test]
fn cross_purpose_substitution_is_refused() {
    let trust = trust_for(&["policy_bundle", "audit_export"], None);
    let payload = json!({"x": 1});
    let env = sign("audit_export", &payload, &trust).expect("signs");
    let mut relabelled = env.clone();
    relabelled["purpose"] = json!("policy_bundle");
    relabelled["domain"] = json!("aigov.policy_bundle.v4\0");
    relabelled["policy_bundle_digest_sha256"] = json!(BUNDLE);
    assert_eq!(
        check(&relabelled, &payload, Some(BUNDLE), &trust),
        Reason::Ed25519Invalid
    );
}

#[test]
fn algorithm_confusion_is_refused() {
    let trust = trust_for(&["policy_bundle"], None);
    let payload = json!({"x": 1});
    let env = sign("policy_bundle", &payload, &trust).expect("signs");
    let mut downgraded = env.clone();
    downgraded["profile"] = json!("ed25519-only");
    assert_eq!(
        check(&downgraded, &payload, Some(BUNDLE), &trust),
        Reason::UnknownProfile
    );
    let mut ed_only = env.clone();
    ed_only["signatures"]
        .as_object_mut()
        .unwrap()
        .remove("ml_dsa_65");
    assert_eq!(
        check(&ed_only, &payload, Some(BUNDLE), &trust),
        Reason::SignatureMissing
    );
    let mut swapped = env.clone();
    let ed = swapped["signatures"]["ed25519"].clone();
    let ml = swapped["signatures"]["ml_dsa_65"].clone();
    swapped["signatures"]["ed25519"] = ml;
    swapped["signatures"]["ml_dsa_65"] = ed;
    assert_eq!(
        check(&swapped, &payload, Some(BUNDLE), &trust),
        Reason::Ed25519Invalid
    );
}

#[test]
fn key_substitution_is_refused() {
    let trust = trust_for(&["policy_bundle"], None);
    let payload = json!({"x": 1});
    let mut env = sign("policy_bundle", &payload, &trust).expect("signs");
    env["kid_ml_dsa_65"] = json!("0".repeat(64));
    assert_eq!(
        check(&env, &payload, Some(BUNDLE), &trust),
        Reason::KidMismatch
    );
}

#[test]
fn trust_file_rejects_ambiguous_and_unknown_content() {
    let mut doc = trust_for(&["policy_bundle"], None);
    doc["issuers"][0]["keys"][0]["fallback"] = json!(true);
    assert!(load_trust(&doc).is_err(), "unknown field must be refused");

    let mut doc = trust_for(&["policy_bundle", "policy_bundle"], None);
    assert_eq!(
        load_trust(&doc).unwrap_err().reason,
        Reason::Malformed,
        "duplicate purpose"
    );
    doc = trust_for(&["casual"], None);
    assert_eq!(load_trust(&doc).unwrap_err().reason, Reason::UnknownPurpose);
    doc = trust_for(&["policy_bundle"], None);
    doc["issuers"][0]["keys"][0]["profile"] = json!("classical-v1");
    assert_eq!(load_trust(&doc).unwrap_err().reason, Reason::UnknownProfile);
}

/// Canonical JSON is shared with Python. The digest below is computed by the Python reference (`canonical_bytes`)
/// for a payload with control characters, non-ASCII and DEL. A mismatch is a canonicalization divergence.
#[test]
fn canonical_payload_digest_matches_the_python_reference() {
    let payload = json!({"s": "a\u{1}\u{e9}\u{7f}\"\\", "n": null, "b": true});
    assert_eq!(
        payload_digest(&payload).unwrap(),
        "b987a8a5d66130b33b1d152abace0e64a4b84e9dd14b8fe8b780ce19e3fe5dec"
    );
}

#[test]
fn payload_numbers_follow_the_export_rules() {
    assert_eq!(
        payload_digest(&json!({"v": 1.5})).unwrap_err().reason,
        Reason::Malformed
    );
    assert_eq!(
        payload_digest(&json!({"v": 18446744073709551616u128 as f64}))
            .unwrap_err()
            .reason,
        Reason::Malformed
    );
    assert!(payload_digest(&json!({"v": 18446744073709551615u64})).is_ok());
}

#[test]
fn shared_vectors_file_is_the_one_the_tests_load() {
    let doc: Value = serde_json::from_str(VECTORS).unwrap();
    assert_eq!(doc["schema"], "aigov.crypto_trust_vectors.v1");
}
