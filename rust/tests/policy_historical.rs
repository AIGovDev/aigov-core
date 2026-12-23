//! Historical policy verification: historical acceptance and current authorization are separate answers, and every
//! missing or inconsistent record fails closed.
mod common;

use aigov_audit::contracts::AIGovPolicyV1;
use aigov_audit::crypto_trust::{
    load_trust, payload_digest, public_keys_for_seeds, sign_envelope, SignRequest, TrustStore,
};
use aigov_audit::policy_historical::{evaluate, CurrentAuthorization, HistoricalVerdict};
use aigov_audit::policy_signing::policy_payload_digest_sha256;
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{DateTime, Utc};
use serde_json::{json, Value};

const ED: [u8; 32] = [0x41; 32];
const ML: [u8; 32] = [0x42; 32];

fn at(s: &str) -> DateTime<Utc> {
    s.parse().unwrap()
}

fn trust(revoked_at: Option<&str>) -> TrustStore {
    let (ed, ml) = public_keys_for_seeds(&ED, &ML).unwrap();
    load_trust(&json!({
        "schema": "aigov.crypto_trust.v3",
        "issuers": [{ "issuer_id": common::ISSUER, "keys": [{
            "profile": "hybrid-v1",
            "ed25519_public_key_base64": STANDARD.encode(ed),
            "ml_dsa_65_public_key_base64": STANDARD.encode(ml),
            "purposes": ["policy_bundle"],
            "tenants": ["*"],
            "active_from_utc": "2020-01-01T00:00:00Z",
            "active_until_utc": null,
            "revoked_at_utc": revoked_at,
        }]}]
    }))
    .unwrap()
}

fn signed(trust: &TrustStore) -> Value {
    let raw = common::base_policy();
    let payload = {
        let mut p = raw.clone();
        p.as_object_mut().unwrap().remove("signatures");
        p
    };
    let digest = payload_digest(&payload).unwrap();
    let env = sign_envelope(&SignRequest {
        purpose: "policy_bundle",
        issuer_id: common::ISSUER,
        signer: "gov-ci",
        created_at_utc: "2026-01-01T00:00:00Z",
        expires_at_utc: None,
        payload: &payload,
        ed25519_seed: &ED,
        ml_dsa_65_seed: &ML,
        trust,
        now: at("2026-06-01T00:00:00Z"),
        profile: "hybrid-v1",
        policy_bundle_digest: Some(&digest),
    })
    .unwrap();
    let mut doc = raw;
    doc["signatures"] = json!([{
        "kind": "hybrid-v1", "signer": "gov-ci", "created_at_utc": "2026-01-01T00:00:00Z",
        "payload_digest_sha256": digest, "envelope": env,
    }]);
    doc
}

fn policy(doc: &Value) -> AIGovPolicyV1 {
    serde_json::from_value(doc.clone()).unwrap()
}

#[test]
fn accepted_before_a_later_revocation_is_historically_valid_but_not_currently_authorized() {
    let reg = trust(Some("2029-06-01T00:00:00Z"));
    let doc = signed(&trust(None));
    let p = policy(&doc);
    let digest = policy_payload_digest_sha256(&p);
    let report = evaluate(
        "tb-policy",
        1,
        &doc,
        &p,
        &reg,
        "abc",
        &[(digest, at("2029-03-01T00:00:00Z"))],
        at("2030-01-01T00:00:00Z"),
    );
    assert_eq!(report.historical_verdict, HistoricalVerdict::Valid);
    assert_eq!(report.current_authorization, CurrentAuthorization::Refused);
    assert_eq!(report.exit_code(), 0);
    assert!(
        report.current_reason.contains("key_revoked"),
        "{}",
        report.current_reason
    );
}

#[test]
fn accepted_after_the_revocation_is_refused_whatever_the_signer_claimed() {
    let reg = trust(Some("2029-06-01T00:00:00Z"));
    let doc = signed(&trust(None)); // the envelope claims 2026, before the revocation
    let p = policy(&doc);
    let digest = policy_payload_digest_sha256(&p);
    let report = evaluate(
        "tb-policy",
        1,
        &doc,
        &p,
        &reg,
        "abc",
        &[(digest, at("2029-07-01T00:00:00Z"))],
        at("2030-01-01T00:00:00Z"),
    );
    assert_eq!(report.historical_verdict, HistoricalVerdict::Refused);
    assert!(
        report.historical_reason.contains("key_revoked"),
        "{}",
        report.historical_reason
    );
    assert_eq!(report.exit_code(), 1);
}

#[test]
fn no_recorded_acceptance_is_unavailable_and_never_valid() {
    let reg = trust(None);
    let doc = signed(&reg);
    let p = policy(&doc);
    let report = evaluate(
        "tb-policy",
        1,
        &doc,
        &p,
        &reg,
        "abc",
        &[],
        at("2026-06-02T00:00:00Z"),
    );
    assert_eq!(report.historical_verdict, HistoricalVerdict::Unavailable);
    assert_eq!(report.history_status, "missing");
    assert_eq!(report.exit_code(), 2);
}

#[test]
fn a_different_recorded_digest_is_refused() {
    let reg = trust(None);
    let doc = signed(&reg);
    let p = policy(&doc);
    let report = evaluate(
        "tb-policy",
        1,
        &doc,
        &p,
        &reg,
        "abc",
        &[("0".repeat(64), at("2026-06-01T00:00:00Z"))],
        at("2026-06-02T00:00:00Z"),
    );
    assert_eq!(report.historical_verdict, HistoricalVerdict::Refused);
    assert_eq!(report.history_status, "digest_mismatch");
    assert_eq!(report.exit_code(), 1);
}

#[test]
fn more_than_one_recorded_acceptance_is_inconsistent_and_unavailable() {
    let reg = trust(None);
    let doc = signed(&reg);
    let p = policy(&doc);
    let digest = policy_payload_digest_sha256(&p);
    let rows = [
        (digest.clone(), at("2026-06-01T00:00:00Z")),
        (digest, at("2026-06-02T00:00:00Z")),
    ];
    let report = evaluate(
        "tb-policy",
        1,
        &doc,
        &p,
        &reg,
        "abc",
        &rows,
        at("2026-06-03T00:00:00Z"),
    );
    assert_eq!(report.historical_verdict, HistoricalVerdict::Unavailable);
    assert_eq!(report.history_status, "inconsistent");
}

#[test]
fn an_unrevoked_bundle_accepted_and_verifying_today_is_valid_and_authorized() {
    let reg = trust(None);
    let doc = signed(&reg);
    let p = policy(&doc);
    let digest = policy_payload_digest_sha256(&p);
    let report = evaluate(
        "tb-policy",
        1,
        &doc,
        &p,
        &reg,
        "abc",
        &[(digest, at("2026-06-01T00:00:00Z"))],
        at("2026-06-02T00:00:00Z"),
    );
    assert_eq!(report.historical_verdict, HistoricalVerdict::Valid);
    assert_eq!(
        report.current_authorization,
        CurrentAuthorization::Authorized
    );
    assert_eq!(report.exit_code(), 0);
    assert_eq!(report.schema, "aigov.historical_policy_verification.v1");
}

#[test]
fn a_tampered_document_is_refused_even_with_a_matching_history_digest() {
    let reg = trust(None);
    let doc = signed(&reg);
    let p = policy(&doc);
    let digest = policy_payload_digest_sha256(&p);
    let mut tampered = doc.clone();
    tampered["policy_id"] = json!("tampered");
    let tp = policy(&tampered);
    let report = evaluate(
        "tb-policy",
        1,
        &tampered,
        &tp,
        &reg,
        "abc",
        &[(digest, at("2026-06-01T00:00:00Z"))],
        at("2026-06-02T00:00:00Z"),
    );
    assert_ne!(report.historical_verdict, HistoricalVerdict::Valid);
}
