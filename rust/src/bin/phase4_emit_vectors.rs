//! Emit the Rust-generated Phase 4 vectors (contracts/phase4/rust_vectors.json): authorizations, approvals and revocations signed by the
//! Rust signers, with expectations written here before any verification. The Python reference verifies this file.
//! Test keys are derived from fixed labels; they must never be used outside tests.
use aigov_audit::authorization_hybrid::{
    args_binding, build_approval, build_authorization, build_revocation, sign_approval,
    sign_authorization, sign_revocation, AuthorizationFields,
};
use aigov_audit::crypto_trust::{load_trust, public_keys_for_seeds, TrustStore};
use aigov_audit::ledger_checkpoint::CheckpointSigner;
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

fn seeds(label: &str) -> ([u8; 32], [u8; 32]) {
    (
        Sha256::digest(format!("phase4-rust-vectors/{label}/ed25519").as_bytes()).into(),
        Sha256::digest(format!("phase4-rust-vectors/{label}/ml-dsa-65").as_bytes()).into(),
    )
}

fn key_entry(label: &str, purpose: &str, tenants: &[&str], revoked: Option<&str>) -> Value {
    let (ed, ml) = seeds(label);
    let (e, m) = public_keys_for_seeds(&ed, &ml).unwrap();
    json!({"profile": "hybrid-v1", "ed25519_public_key_base64": STANDARD.encode(e), "ml_dsa_65_public_key_base64": STANDARD.encode(m), "purposes": [purpose], "tenants": tenants, "active_from_utc": "2020-01-01T00:00:00Z", "active_until_utc": null, "revoked_at_utc": revoked})
}

fn trust_doc() -> Value {
    json!({"schema": "aigov.crypto_trust.v3", "issuers": [
        {"issuer_id": "core", "keys": [key_entry("core-t1", "execution_authorization", &["t1"], None), key_entry("core-t2", "execution_authorization", &["t2"], None)]},
        {"issuer_id": "approvals", "keys": [key_entry("approver", "human_approval", &["t1"], None)]},
        {"issuer_id": "revocations", "keys": [key_entry("revoker", "authorization_revocation", &["t1"], None)]},
    ]})
}

fn at(s: &str) -> DateTime<Utc> {
    s.parse().unwrap()
}

fn signer<'a>(issuer: &'a str, label: &'a str, t: &'a TrustStore) -> CheckpointSigner<'a> {
    let (ed, ml) = Box::leak(Box::new(seeds(label)));
    CheckpointSigner {
        issuer_id: issuer,
        signer: label,
        created_at_utc: "2029-12-31T12:00:00Z",
        ed25519_seed: ed,
        ml_dsa_65_seed: ml,
        trust: t,
        now: at("2029-12-31T12:00:00Z"),
    }
}

fn wrap(s: &aigov_audit::authorization_hybrid::Signed) -> Value {
    json!({"envelope": s.envelope, "payload": s.payload})
}

fn main() {
    let out: PathBuf = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("contracts/phase4/rust_vectors.json"));
    let trust_json = trust_doc();
    let t = load_trust(&trust_json).unwrap();
    let hash = args_binding(&json!({"path": "/tmp/report.txt"})).unwrap();
    let action = json!({"tenant": "t1", "tool_name": "write_file", "args_binding_hash": hash, "executor_audience": "executor-a"});
    let now = "2030-01-01T00:00:00Z";
    let approval = sign_approval(
        &build_approval(
            "appr-1",
            "t1",
            "alice",
            "write_file",
            &hash,
            "2029-12-31T12:00:00Z",
            "2030-06-01T00:00:00Z",
        ),
        &signer("approvals", "approver", &t),
    )
    .unwrap();
    let fields =
        |id: &'static str, tenant: &'static str, expires: &'static str| AuthorizationFields {
            authorization_id: id,
            tenant,
            run_id: "run-1",
            tool_name: "write_file",
            args_binding_hash: Box::leak(hash.clone().into_boxed_str()),
            executor_audience: "executor-a",
            approval_id: "appr-1",
            issued_at_utc: "2029-12-31T12:00:00Z",
            expires_at_utc: expires,
            fencing_epoch: None,
        };
    let auth = sign_authorization(
        &build_authorization(&fields("auth-1", "t1", "2030-01-02T00:00:00Z")),
        &signer("core", "core-t1", &t),
    )
    .unwrap();
    let mut cases: Vec<Value> = Vec::new();
    let mut case = |name: &str, kind: &str, input: Value, expect: Value| {
        cases.push(json!({"name": name, "kind": kind, "input": input, "expect": expect, "generator": "rust"}));
    };
    let base = |auth: &Value,
                approval_v: &Value,
                act: &Value,
                now: &str,
                key_time: &str,
                revoked: Value,
                consumed: Value| {
        json!({"authorization": auth, "approval": approval_v, "trust": trust_json, "action": act, "now": now, "key_time": key_time, "revoked": revoked, "consumed": consumed})
    };
    let ap = wrap(&approval);
    let au = wrap(&auth);

    // Accepted, then refused, each expectation written before the verifier runs.
    case(
        "rust_authorization_accepted",
        "authorization",
        base(&au, &ap, &action, now, now, json!([]), json!([])),
        json!("ok"),
    );
    case(
        "rust_authorization_expired",
        "authorization",
        base(
            &au,
            &ap,
            &action,
            "2030-01-02T00:00:00Z",
            "2030-01-02T00:00:00Z",
            json!([]),
            json!([]),
        ),
        json!({"refuse_contains": "authorization_expired"}),
    );
    case(
        "rust_authorization_replayed",
        "authorization",
        base(&au, &ap, &action, now, now, json!([]), json!(["auth-1"])),
        json!({"refuse_contains": "authorization_replayed"}),
    );
    case(
        "rust_authorization_revoked",
        "authorization",
        base(&au, &ap, &action, now, now, json!(["auth-1"]), json!([])),
        json!({"refuse_contains": "authorization_revoked"}),
    );
    let mut other_tool = action.clone();
    other_tool["tool_name"] = json!("delete_file");
    case(
        "rust_authorization_tool_substituted",
        "authorization",
        base(&au, &ap, &other_tool, now, now, json!([]), json!([])),
        json!({"refuse_contains": "action_mismatch"}),
    );
    let mut other_aud = action.clone();
    other_aud["executor_audience"] = json!("executor-b");
    case(
        "rust_authorization_audience_substituted",
        "authorization",
        base(&au, &ap, &other_aud, now, now, json!([]), json!([])),
        json!({"refuse_contains": "audience_mismatch"}),
    );
    let stripped_sig = auth.envelope["signatures"]["ed25519"].clone();
    let mut stripped = au.clone();
    stripped["envelope"]["signatures"] = json!({"ed25519": stripped_sig});
    case(
        "rust_authorization_signature_stripped",
        "authorization",
        base(&stripped, &ap, &action, now, now, json!([]), json!([])),
        json!({"refuse_contains": "signature_missing"}),
    );
    // A second authorization for the same approval, signed by the t2 key but claiming t1: the signer refuses it, and the verifier refuses the raw envelope.
    let t2_payload = build_authorization(&fields("auth-t2", "t1", "2030-01-02T00:00:00Z"));
    assert!(sign_authorization(&t2_payload, &signer("core", "core-t2", &t)).is_err());
    let raw = aigov_audit::crypto_trust::sign_envelope(&aigov_audit::crypto_trust::SignRequest {
        purpose: "execution_authorization",
        issuer_id: "core",
        signer: "core-t2",
        created_at_utc: "2029-12-31T12:00:00Z",
        expires_at_utc: None,
        payload: &t2_payload,
        ed25519_seed: &seeds("core-t2").0,
        ml_dsa_65_seed: &seeds("core-t2").1,
        trust: &t,
        now: at("2029-12-31T12:00:00Z"),
        profile: "hybrid-v1",
        policy_bundle_digest: None,
    })
    .unwrap();
    let raw_auth = json!({"envelope": raw, "payload": t2_payload});
    case(
        "rust_authorization_signed_for_other_tenant_key",
        "authorization",
        base(&raw_auth, &ap, &action, now, now, json!([]), json!([])),
        json!({"refuse_contains": "tenant_not_covered"}),
    );
    // The approval alone.
    cases.push(json!({"name": "rust_approval_accepted", "kind": "approval", "input": {"envelope": ap["envelope"], "payload": ap["payload"], "trust": trust_json, "action": action, "now": now, "key_time": now}, "expect": "ok", "generator": "rust"}));
    // Revocation: effective, then not yet effective.
    let rev = sign_revocation(
        &build_revocation("rev-1", "t1", &["auth-1"], "2029-12-31T23:00:00Z"),
        &signer("revocations", "revoker", &t),
    )
    .unwrap();
    let rv = wrap(&rev);
    cases.push(json!({"name": "rust_revocation_effective", "kind": "revocation", "input": {"envelope": rv["envelope"], "payload": rv["payload"], "trust": trust_json, "tenant": "t1", "now": now, "key_time": now}, "expect": {"revoked": ["auth-1"]}, "generator": "rust"}));
    let future = sign_revocation(
        &build_revocation("rev-2", "t1", &["auth-1"], "2030-02-01T00:00:00Z"),
        &signer("revocations", "revoker", &t),
    )
    .unwrap();
    let fv = wrap(&future);
    cases.push(json!({"name": "rust_revocation_not_yet_effective", "kind": "revocation", "input": {"envelope": fv["envelope"], "payload": fv["payload"], "trust": trust_json, "tenant": "t1", "now": now, "key_time": now}, "expect": {"revoked": []}, "generator": "rust"}));

    let doc = json!({"schema": "aigov.phase4_authorization_vectors.v1", "generator": "rust", "cases": cases});
    std::fs::write(&out, serde_json::to_string_pretty(&doc).unwrap() + "\n").unwrap();
    println!(
        "wrote {} cases to {}",
        doc["cases"].as_array().unwrap().len(),
        out.display()
    );
}
