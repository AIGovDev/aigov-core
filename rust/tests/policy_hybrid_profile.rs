//! Hybrid-v1 policy bundles: a bundle is accepted only with a valid hybrid record, whose trust-layer envelope
//! binds this exact document, the bundle issuer, and a key that is valid and unrevoked at the verifier's clock.
mod common;

use aigov_audit::aigov_environment::AIGovEnvironment;
use aigov_audit::contracts::AIGovPolicyV1;
use aigov_audit::crypto_trust::{
    load_trust, payload_digest, public_keys_for_seeds, sign_envelope, SignRequest, TrustStore,
};
use aigov_audit::policy_signing::{verify_hybrid_policy, verify_policy_bundle, PolicyProfile};
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{DateTime, Utc};
use serde_json::{json, Value};

const ED: [u8; 32] = [0x31; 32];
const ML: [u8; 32] = [0x32; 32];
const CREATED: &str = "2026-01-01T00:00:00Z";

fn now() -> DateTime<Utc> {
    "2030-01-01T00:00:00Z".parse().unwrap()
}

fn trust_with(
    issuer: &str,
    purposes: &[&str],
    active_from: &str,
    active_until: Option<&str>,
    revoked_at: Option<&str>,
) -> TrustStore {
    let (ed, ml) = public_keys_for_seeds(&ED, &ML).unwrap();
    load_trust(&json!({
        "schema": "aigov.crypto_trust.v2",
        "issuers": [{ "issuer_id": issuer, "keys": [{
            "profile": "hybrid-v1",
            "ed25519_public_key_base64": STANDARD.encode(ed),
            "ml_dsa_65_public_key_base64": STANDARD.encode(ml),
            "purposes": purposes,
            "active_from_utc": active_from,
            "active_until_utc": active_until,
            "revoked_at_utc": revoked_at,
        }]}]
    }))
    .unwrap()
}

fn valid_trust() -> TrustStore {
    trust_with(
        common::ISSUER,
        &["policy_bundle"],
        "2020-01-01T00:00:00Z",
        None,
        None,
    )
}

/// A bundle carrying one hybrid record made by the trust layer for `purpose`, `issuer` and `trust`.
fn signed_bundle(purpose: &str, issuer: &str, trust: &TrustStore) -> Value {
    let raw = common::base_policy();
    let payload = {
        let mut p = raw.clone();
        p.as_object_mut().unwrap().remove("signatures");
        p
    };
    let digest = payload_digest(&payload).unwrap();
    let env = sign_envelope(&SignRequest {
        purpose,
        issuer_id: issuer,
        signer: "gov-ci",
        created_at_utc: CREATED,
        expires_at_utc: None,
        payload: &payload,
        ed25519_seed: &ED,
        ml_dsa_65_seed: &ML,
        trust,
        now: now(),
        profile: "hybrid-v1",
        policy_bundle_digest: Some(&digest),
    })
    .expect("trust layer signs the bundle");
    let mut doc = raw;
    doc["signatures"] = json!([{
        "kind": "hybrid-v1",
        "signer": "gov-ci",
        "created_at_utc": CREATED,
        "payload_digest_sha256": digest,
        "envelope": env,
    }]);
    doc
}

fn verify(doc: &Value, trust: &TrustStore) -> Result<(), String> {
    let policy: AIGovPolicyV1 = serde_json::from_value(doc.clone()).expect("policy parses");
    verify_hybrid_policy(trust, doc, &policy, now())
}

#[test]
fn a_bundle_with_a_valid_hybrid_record_is_accepted() {
    let doc = signed_bundle("policy_bundle", common::ISSUER, &valid_trust());
    verify(&doc, &valid_trust()).expect("valid hybrid bundle");
}

#[test]
fn a_classical_only_bundle_does_not_satisfy_the_hybrid_profile() {
    let doc = common::base_policy(); // no hybrid record at all: classical records never count
    let err = verify(&doc, &valid_trust()).expect_err("downgrade refused");
    assert!(err.contains("no valid hybrid-v1 policy signature"), "{err}");
}

#[test]
fn an_altered_document_breaks_the_bound_digest() {
    let mut doc = signed_bundle("policy_bundle", common::ISSUER, &valid_trust());
    doc["policy_id"] = json!("tampered");
    let err = verify(&doc, &valid_trust()).expect_err("tampered bundle refused");
    assert!(err.contains("different bundle digest"), "{err}");
}

#[test]
fn a_record_without_its_envelope_is_refused() {
    let mut doc = signed_bundle("policy_bundle", common::ISSUER, &valid_trust());
    doc["signatures"][0]
        .as_object_mut()
        .unwrap()
        .remove("envelope");
    let err = verify(&doc, &valid_trust()).expect_err("no envelope");
    assert!(err.contains("no envelope"), "{err}");
}

#[test]
fn a_missing_post_quantum_signature_is_refused() {
    let mut doc = signed_bundle("policy_bundle", common::ISSUER, &valid_trust());
    doc["signatures"][0]["envelope"]["signatures"]
        .as_object_mut()
        .unwrap()
        .remove("ml_dsa_65");
    let err = verify(&doc, &valid_trust()).expect_err("single signature refused");
    assert!(err.contains("signature_missing"), "{err}");
}

#[test]
fn an_envelope_for_another_purpose_is_refused() {
    let trust = trust_with(
        common::ISSUER,
        &["policy_bundle", "audit_export"],
        "2020-01-01T00:00:00Z",
        None,
        None,
    );
    let doc = signed_bundle("audit_export", common::ISSUER, &trust);
    let err = verify(&doc, &trust).expect_err("cross-purpose substitution refused");
    assert!(err.contains("not for the policy_bundle purpose"), "{err}");
}

#[test]
fn an_envelope_from_another_issuer_is_refused() {
    let trust = trust_with(
        "other-issuer",
        &["policy_bundle"],
        "2020-01-01T00:00:00Z",
        None,
        None,
    );
    let doc = signed_bundle("policy_bundle", "other-issuer", &trust);
    let err = verify(&doc, &trust).expect_err("issuer binding");
    assert!(err.contains("issuer does not match"), "{err}");
}

#[test]
fn a_revoked_key_is_refused_at_the_verifier_clock() {
    let trust = trust_with(
        common::ISSUER,
        &["policy_bundle"],
        "2020-01-01T00:00:00Z",
        None,
        Some("2029-06-01T00:00:00Z"),
    );
    let doc = signed_bundle("policy_bundle", common::ISSUER, &valid_trust());
    let err = verify(&doc, &trust).expect_err("revoked key refused");
    assert!(err.contains("key_revoked"), "{err}");
}

#[test]
fn an_expired_key_is_refused_at_the_verifier_clock() {
    let trust = trust_with(
        common::ISSUER,
        &["policy_bundle"],
        "2020-01-01T00:00:00Z",
        Some("2029-01-01T00:00:00Z"),
        None,
    );
    let doc = signed_bundle("policy_bundle", common::ISSUER, &valid_trust());
    let err = verify(&doc, &trust).expect_err("expired key refused");
    assert!(err.contains("key_expired"), "{err}");
}

#[test]
fn a_key_that_is_not_yet_active_is_refused() {
    let trust = trust_with(
        common::ISSUER,
        &["policy_bundle"],
        "2031-01-01T00:00:00Z",
        None,
        None,
    );
    let doc = signed_bundle("policy_bundle", common::ISSUER, &valid_trust());
    let err = verify(&doc, &trust).expect_err("not yet active refused");
    assert!(err.contains("key_not_yet_active"), "{err}");
}

#[test]
fn a_key_not_scoped_to_policy_bundles_is_refused() {
    let trust = trust_with(
        common::ISSUER,
        &["audit_export"],
        "2020-01-01T00:00:00Z",
        None,
        None,
    );
    let doc = signed_bundle("policy_bundle", common::ISSUER, &valid_trust());
    let err = verify(&doc, &trust).expect_err("purpose scope enforced");
    assert!(err.contains("no_key_for_purpose"), "{err}");
}

#[test]
fn the_hybrid_profile_cannot_run_without_its_trust_roots() {
    let doc = signed_bundle("policy_bundle", common::ISSUER, &valid_trust());
    let policy: AIGovPolicyV1 = serde_json::from_value(doc.clone()).unwrap();
    let err = verify_policy_bundle(
        AIGovEnvironment::Prod,
        PolicyProfile::HybridV1,
        None,
        None,
        &doc,
        &policy,
        now(),
    )
    .expect_err("no trust roots, no verification");
    assert!(err.contains("AIGOV_TRUST_LAYER_FILE required"), "{err}");
}

#[test]
fn historical_validity_follows_the_trusted_acceptance_time_not_the_claimed_one() {
    use aigov_audit::policy_signing::verify_hybrid_policy_as_of;
    // The key is revoked on 2029-06-01. The envelope claims a creation time before the revocation.
    let trust = trust_with(
        common::ISSUER,
        &["policy_bundle"],
        "2020-01-01T00:00:00Z",
        None,
        Some("2029-06-01T00:00:00Z"),
    );
    let doc = signed_bundle("policy_bundle", common::ISSUER, &valid_trust());
    let policy: AIGovPolicyV1 = serde_json::from_value(doc.clone()).unwrap();
    // Accepted before the revocation (trusted history says so): historically valid.
    let before: DateTime<Utc> = "2029-03-01T00:00:00Z".parse().unwrap();
    verify_hybrid_policy_as_of(&trust, &doc, &policy, before).expect("accepted before revocation");
    // Accepted after the revocation: refused, whatever creation time the signer claimed.
    let after: DateTime<Utc> = "2029-07-01T00:00:00Z".parse().unwrap();
    let err = verify_hybrid_policy_as_of(&trust, &doc, &policy, after)
        .expect_err("accepted after revocation");
    assert!(err.contains("key_revoked"), "{err}");
}
