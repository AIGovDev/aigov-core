//! Hybrid approvals and authorizations issued by AIGov Core, through the HTTP API on PostgreSQL, and the promotion that uses them.
//! The approval is recorded by an approver principal in its own name; the authorization is issued by Core from that recorded,
//! verified approval; the promotion carries Core's authorization and is recorded once. One process-wide configuration.
//! Requires AIGOV_TEST_PG_ADMIN_URL (a disposable database). Run with --ignored.

mod common;

use aigov_audit::authorization_hybrid::{args_binding, build_approval, build_revocation, sign_approval, sign_revocation, Action, Signed, Times};
use aigov_audit::build_app_state;
use aigov_audit::build_router;
use aigov_audit::crypto_trust::{load_trust, public_keys_for_seeds, TrustStore};
use aigov_audit::ledger_checkpoint::CheckpointSigner;
use aigov_audit::pg_authorization::record_revocation;
use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{Duration, Utc};
use ed25519_dalek::{Signer, SigningKey};
use aigov_audit::identity_assertion::{self, signing_input};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

const APPROVER: ([u8; 32], [u8; 32]) = ([0xa1; 32], [0xa2; 32]);
const GATEWAY_SEED: [u8; 32] = [0xb1; 32];
const IDP: &str = "https://idp.test";
const REVOKER: ([u8; 32], [u8; 32]) = ([0xa5; 32], [0xa6; 32]);
const CORE_SIGN: ([u8; 32], [u8; 32]) = ([0xa3; 32], [0xa4; 32]);
const AUDIENCE: &str = "model-promotion";
const TENANT: &str = "tenant-iss";

fn key(seeds: ([u8; 32], [u8; 32]), purpose: &str) -> Value {
    let (e, m) = public_keys_for_seeds(&seeds.0, &seeds.1).unwrap();
    json!({"profile": "hybrid-v1", "ed25519_public_key_base64": STANDARD.encode(e), "ml_dsa_65_public_key_base64": STANDARD.encode(m), "purposes": [purpose], "tenants": [TENANT], "active_from_utc": "2020-01-01T00:00:00Z", "active_until_utc": null, "revoked_at_utc": null})
}

fn trust_doc() -> Value {
    json!({"schema": "aigov.crypto_trust.v3", "issuers": [
        {"issuer_id": "core", "keys": [key(CORE_SIGN, "execution_authorization")]},
        {"issuer_id": "approvals", "keys": [key(APPROVER, "human_approval")]},
        {"issuer_id": "revocations", "keys": [key(REVOKER, "authorization_revocation")]},
    ]})
}

fn trust() -> TrustStore {
    load_trust(&trust_doc()).unwrap()
}

fn stamp(t: chrono::DateTime<Utc>) -> String {
    t.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

fn signer<'a>(issuer: &'a str, seeds: &'a ([u8; 32], [u8; 32]), t: &'a TrustStore, now: chrono::DateTime<Utc>, created: &'a str) -> CheckpointSigner<'a> {
    CheckpointSigner { issuer_id: issuer, signer: issuer, created_at_utc: created, ed25519_seed: &seeds.0, ml_dsa_65_seed: &seeds.1, trust: t, now }
}

/// The approver's signed approval for a promotion payload, in the approver's own name, valid now.
fn approval_for(payload: &Value, approval_id: &str, approver: &str, expires: chrono::DateTime<Utc>, t: &TrustStore, now: chrono::DateTime<Utc>) -> Signed {
    let hash = args_binding(payload).unwrap();
    let created = stamp(now - Duration::hours(3));
    sign_approval(
        &build_approval(approval_id, TENANT, approver, "model_promoted", &hash, &stamp(now - Duration::hours(2)), &stamp(expires)),
        &signer("approvals", &APPROVER, t, now, &created),
    )
    .unwrap()
}

/// A gateway-signed identity assertion for (issuer, subject), bound to one action. Test fixture only: the gateway key is isolated.
#[allow(clippy::too_many_arguments)]
fn assertion(sub: &str, tenant: &str, tool: &str, args: &str, aud: &str, iat: chrono::DateTime<Utc>, exp: chrono::DateTime<Utc>, key: &SigningKey) -> Value {
    let claims = json!({"iss": IDP, "sub": sub, "aud": aud, "tenant": tenant, "tool_name": tool, "args_binding_hash": args,
        "iat": stamp(iat), "exp": stamp(exp)});
    let sig = key.sign(&signing_input(&claims));
    json!({"key_id": "gw-1", "claims": claims, "signature": STANDARD.encode(sig.to_bytes())})
}

fn valid_assertion(sub: &str, payload: &Value, now: chrono::DateTime<Utc>) -> Value {
    let args = args_binding(payload).unwrap();
    assertion(sub, TENANT, "model_promoted", &args, identity_assertion::AUDIENCE, now, now + Duration::minutes(5), &SigningKey::from_bytes(&GATEWAY_SEED))
}

/// The assertion that authorizes an approval revocation: bound to the approval id (the revocation tool), not to promotion arguments.
fn revocation_assertion(sub: &str, approval_id: &str, now: chrono::DateTime<Utc>) -> Value {
    assertion(
        sub,
        TENANT,
        aigov_audit::identity_assertion::REVOCATION_TOOL,
        &aigov_audit::identity_assertion::revocation_binding(approval_id),
        identity_assertion::AUDIENCE,
        now,
        now + Duration::minutes(5),
        &SigningKey::from_bytes(&GATEWAY_SEED),
    )
}

fn approval_body(payload: &Value, approval: &Signed, identity: Value) -> Value {
    json!({"promotion_payload": payload, "approval": {"envelope": approval.envelope, "payload": approval.payload}, "identity_assertion": identity})
}

/// A promotion payload with the full linkage that Core's prerequisites require.
fn full_payload(mv: &str) -> Value {
    json!({"ai_system_id": "sys-1", "dataset_id": "ds-1", "model_version_id": mv, "assessment_id": "a-1", "risk_id": "r-1",
        "dataset_governance_commitment": "basic"})
}

/// The evaluation (agent) and the approving risk review (approver) that the promotion of `mv` requires, posted through /evidence.
async fn post_prerequisites(app: &axum::Router, agent_key: &str, approver_key: &str, mv: &str, run: &str) {
    let eval = json!({"event_id": format!("prq-eval-{mv}"), "event_type": "evaluation_reported", "ts_utc": "2026-12-25T10:00:00Z",
        "actor": "agent", "system": "prq", "run_id": run, "payload": {"ai_system_id": "sys-1", "dataset_id": "ds-1",
        "model_version_id": mv, "metric": "accuracy", "value": 0.95, "threshold": 0.8, "passed": true}});
    let review = json!({"event_id": format!("prq-review-{mv}"), "event_type": "risk_reviewed", "ts_utc": "2026-12-25T10:00:00Z",
        "actor": "risk_officer", "system": "prq", "run_id": run, "payload": {"ai_system_id": "sys-1", "dataset_id": "ds-1",
        "model_version_id": mv, "assessment_id": "a-1", "risk_id": "r-1", "dataset_governance_commitment": "basic",
        "decision": "approve", "reviewer": "risk_officer", "justification": "test"}});
    for (k, body) in [(agent_key, eval), (approver_key, review)] {
        let res = app.clone().oneshot(
            axum::http::Request::builder().method("POST").uri("/evidence")
                .header(axum::http::header::AUTHORIZATION, format!("Bearer {k}"))
                .header(axum::http::header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(body.to_string())).unwrap(),
        ).await.unwrap();
        assert_eq!(res.status(), axum::http::StatusCode::OK, "prerequisite refused for {mv}");
    }
}

async fn call(app: &axum::Router, method: &str, path: &str, key: &str, body: Option<&Value>) -> (StatusCode, Value) {
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .header(header::AUTHORIZATION, format!("Bearer {key}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.map(|b| b.to_string()).unwrap_or_default()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

fn promotion_event(id: &str, payload: &Value, auth: Option<&Value>, approval: Option<&Value>) -> Value {
    let mut p = payload.clone();
    if let Some(a) = auth {
        p["authorization"] = a.clone();
    }
    if let Some(a) = approval {
        p["approval"] = a.clone();
    }
    json!({"event_id": id, "event_type": "model_promoted", "ts_utc": stamp(Utc::now()), "actor": "agent", "system": "promotion", "run_id": "run-iss", "payload": p})
}

fn env_for_core(trust_path: &std::path::Path, seeds_path: &std::path::Path) {
    std::env::set_var("AIGOV_ENVIRONMENT", "dev");
    std::env::set_var("AIGOV_LEDGER_BACKEND", "postgres");
    std::env::set_var("AIGOV_DB_DURABILITY", "single_node");
    std::env::set_var("AIGOV_AUTO_MIGRATE", "true");
    std::env::set_var("AIGOV_API_USAGE_STORE", "memory");
    std::env::set_var("AIGOV_POLICY_DIR", env!("CARGO_MANIFEST_DIR"));
    std::env::set_var("AIGOV_AUTHORIZATION_TRUST_FILE", trust_path);
    std::env::set_var("AIGOV_AUTHORIZATION_SIGNER_SEEDS_FILE", seeds_path);
    std::env::set_var("AIGOV_EXECUTOR_AUDIENCE", AUDIENCE);
    std::env::set_var("AIGOV_AUTHORIZATION_TTL_SECONDS", "300");
    let gw = SigningKey::from_bytes(&GATEWAY_SEED).verifying_key();
    std::env::set_var(
        "AIGOV_IDENTITY_KEYS_JSON",
        json!([{"key_id": "gw-1", "ed25519_public_key_base64": STANDARD.encode(gw.to_bytes()), "tenants": [TENANT]}]).to_string(),
    );
    std::env::set_var(
        "AIGOV_HUMAN_BINDINGS_JSON",
        json!([
            {"issuer": IDP, "subject": "alice-sub", "tenant": TENANT, "principal": "approver:alice", "signer_issuer_id": "approvals"},
            {"issuer": IDP, "subject": "bob-sub", "tenant": TENANT, "principal": "approver:bob", "signer_issuer_id": "approvals-bob"},
            {"issuer": IDP, "subject": "carol-sub", "tenant": "other-tenant", "principal": "approver:carol", "signer_issuer_id": "approvals"},
        ])
        .to_string(),
    );
    std::env::set_var("AIGOV_API_KEYS", "key-agent,key-approver,key-approver-bob");
    std::env::set_var(
        "AIGOV_API_KEYS_JSON",
        json!({"key-agent": TENANT, "key-approver": TENANT, "key-approver-bob": TENANT}).to_string(),
    );
    std::env::set_var(
        "AIGOV_PRINCIPALS_JSON",
        json!({
            "key-agent": {"principal": "agent:promoter", "identity": "promoter", "role": "agent", "tenant": TENANT},
            "key-approver": {"principal": "approver:alice", "identity": "alice", "role": "approver", "tenant": TENANT},
            "key-approver-bob": {"principal": "approver:bob", "identity": "bob", "role": "approver", "tenant": TENANT},
        })
        .to_string(),
    );
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn approvals_and_authorizations_are_issued_by_core_and_used_once() {
    let url = common::fresh_database_url().await.expect("AIGOV_TEST_PG_ADMIN_URL");
    let dir = tempfile::TempDir::new().unwrap();
    let trust_path = dir.path().join("trust.json");
    std::fs::write(&trust_path, trust_doc().to_string()).unwrap();
    let seeds_path = dir.path().join("signer.seeds");
    std::fs::write(&seeds_path, format!("{}\n{}\n", hex::encode(CORE_SIGN.0), hex::encode(CORE_SIGN.1))).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&seeds_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    env_for_core(&trust_path, &seeds_path);
    std::env::set_var("AIGOV_DATABASE_URL", &url);
    std::env::set_var("AIGOV_LEDGER_DIR", dir.path());
    let pool = aigov_audit::db::init_pool_from_env().await.expect("pool");
    let t = trust();
    let now = Utc::now();
    let app = build_router(build_app_state().await.expect("core state"));
    post_prerequisites(&app, "key-agent", "key-approver", "mv-iss", "run-iss").await;
    post_prerequisites(&app, "key-agent", "key-approver", "mv-revoked", "run-iss").await;

    let payload = full_payload("mv-iss");
    let approval = approval_for(&payload, "ha-iss-1", "approver:alice", now + Duration::hours(2), &t, now);
    let approval_json = json!({"envelope": approval.envelope, "payload": approval.payload});

    // 1. An approver credential records the approval in its own name.
    let (st, body) = call(&app, "POST", "/approvals", "key-approver", Some(&approval_body(&payload, &approval, valid_assertion("alice-sub", &payload, now)))).await;
    assert_eq!(st, StatusCode::OK, "{body}");

    // 2. Negative identity cases. Each one is refused and records nothing.
    let refused = |st: StatusCode, body: &Value, code: &str, reason: Option<&str>| {
        assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["error"]["code"], code, "{body}");
        if let Some(r) = reason {
            assert_eq!(body["error"]["details"]["reason"], r, "{body}");
        }
    };
    let neg_payload = full_payload("mv-neg");
    let neg_approval = approval_for(&neg_payload, "ha-neg", "approver:alice", now + Duration::hours(2), &t, now);
    let neg_json = json!({"envelope": neg_approval.envelope, "payload": neg_approval.payload});
    let key = SigningKey::from_bytes(&GATEWAY_SEED);
    let args = args_binding(&neg_payload).unwrap();
    let good = |sub: &str| assertion(sub, TENANT, "model_promoted", &args, identity_assertion::AUDIENCE, now, now + Duration::minutes(5), &key);
    let post = |ident: Value| approval_body(&neg_payload, &neg_approval, ident);

    // 2a. Forged assertion: the subject was changed after signing.
    let mut forged = good("alice-sub");
    forged["claims"]["sub"] = json!("bob-sub");
    let (st, body) = call(&app, "POST", "/approvals", "key-approver", Some(&post(forged))).await;
    refused(st, &body, "IDENTITY_REFUSED", Some("identity: bad_signature"));
    // 2b. Incorrect audience: a validly signed assertion for another audience.
    let wrong_aud = assertion("alice-sub", TENANT, "model_promoted", &args, "some-other-service", now, now + Duration::minutes(5), &key);
    let (st, body) = call(&app, "POST", "/approvals", "key-approver", Some(&post(wrong_aud))).await;
    refused(st, &body, "IDENTITY_REFUSED", Some("identity: audience_mismatch"));
    // 2c. Expired assertion, and an over-long one.
    let expired = assertion("alice-sub", TENANT, "model_promoted", &args, identity_assertion::AUDIENCE, now - Duration::minutes(20), now - Duration::minutes(10), &key);
    let (st, body) = call(&app, "POST", "/approvals", "key-approver", Some(&post(expired))).await;
    refused(st, &body, "IDENTITY_REFUSED", Some("identity: expired"));
    let long = assertion("alice-sub", TENANT, "model_promoted", &args, identity_assertion::AUDIENCE, now, now + Duration::hours(2), &key);
    let (st, body) = call(&app, "POST", "/approvals", "key-approver", Some(&post(long))).await;
    refused(st, &body, "IDENTITY_REFUSED", Some("identity: lifetime_too_long"));
    // 2d. An assertion bound to another promotion's arguments cannot approve this one.
    let other_args = assertion("alice-sub", TENANT, "model_promoted", "0".repeat(64).as_str(), identity_assertion::AUDIENCE, now, now + Duration::minutes(5), &key);
    let (st, body) = call(&app, "POST", "/approvals", "key-approver", Some(&post(other_args))).await;
    refused(st, &body, "IDENTITY_REFUSED", Some("identity: argument_mismatch"));
    // 2e. An unregistered human, with a valid assertion from the gateway.
    let (st, body) = call(&app, "POST", "/approvals", "key-approver", Some(&post(good("mallory-sub")))).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["code"], "IDENTITY_NOT_BOUND");
    // 2f. Cross-tenant delegation: carol is registered for another tenant, asserted for this one.
    let (st, body) = call(&app, "POST", "/approvals", "key-approver", Some(&post(good("carol-sub")))).await;
    refused(st, &body, "CROSS_TENANT_DELEGATION", None);
    // 2g. Identity substitution: bob's valid assertion, alice's approval. The approval names alice, not bob.
    let (st, body) = call(&app, "POST", "/approvals", "key-approver-bob", Some(&post(good("bob-sub")))).await;
    refused(st, &body, "APPROVER_IMPERSONATION", None);
    // 2h. No assertion at all: fail closed.
    let (st, body) = call(&app, "POST", "/approvals", "key-approver", Some(&json!({"promotion_payload": neg_payload, "approval": neg_json}))).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"]["code"], "IDENTITY_REQUIRED");
    // 2i. The agent may not record an approval, with or without an assertion.
    let (st, body) = call(&app, "POST", "/approvals", "key-agent", Some(&approval_body(&payload, &approval, valid_assertion("alice-sub", &payload, now)))).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["code"], "ROLE_NOT_PERMITTED");
    // 2j. Nothing from the refused cases was recorded.
    let (st, body) = call(&app, "POST", "/authorizations", "key-agent", Some(&json!({"promotion_payload": neg_payload, "approval_id": "ha-neg", "run_id": "run-iss"}))).await;
    assert_eq!(st, StatusCode::NOT_FOUND, "a refused approval is not recorded: {body}");
    let auth_req = json!({"promotion_payload": payload, "approval_id": "ha-iss-1", "run_id": "run-iss"});
    let (st, body) = call(&app, "POST", "/authorizations", "key-approver", Some(&auth_req)).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");

    // 4. An authorization for an approval that was never recorded is not issued.
    let (st, body) = call(&app, "POST", "/authorizations", "key-agent", Some(&json!({"promotion_payload": payload, "approval_id": "ha-never", "run_id": "run-iss"}))).await;
    assert_eq!(st, StatusCode::NOT_FOUND, "{body}");

    // 5. The agent asks Core for the authorization of the recorded approval; Core issues it.
    let (st, body) = call(&app, "POST", "/authorizations", "key-agent", Some(&auth_req)).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let auth = body["authorization"].clone();
    assert!(auth["payload"]["authorization_id"].as_str().unwrap().starts_with("auth-"));
    assert!(auth.get("execution_authorization").is_none());

    // 6. The promotion carries Core's authorization and is recorded once.
    let event = promotion_event("pr-iss-1", &payload, Some(&auth), Some(&approval_json));
    let (st, body) = call(&app, "POST", "/evidence", "key-agent", Some(&event)).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let record = body["record_hash"].as_str().unwrap().to_string();

    // 7. An identical retry returns the stored record and issues nothing.
    let (st, body) = call(&app, "POST", "/evidence", "key-agent", Some(&event)).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["duplicate"], true);
    assert_eq!(body["record_hash"], record.as_str());

    // 8. A second promotion on the same approval, with a second authorization, is refused: the approval is consumed.
    let (st2, body2) = call(&app, "POST", "/authorizations", "key-agent", Some(&auth_req)).await;
    assert_eq!(st2, StatusCode::OK, "Core may issue again; the promotion consumes the approval once: {body2}");
    let second = promotion_event("pr-iss-2", &payload, Some(&body2["authorization"]), Some(&approval_json));
    let (st, body) = call(&app, "POST", "/evidence", "key-agent", Some(&second)).await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "APPROVAL_CONSUMED");

    // 9. A revoked authorization is refused at the commit boundary.
    let revoke_payload = full_payload("mv-revoked");
    let approval2 = approval_for(&revoke_payload, "ha-iss-rev", "approver:alice", now + Duration::hours(2), &t, now);
    let approval2_json = json!({"envelope": approval2.envelope, "payload": approval2.payload});
    let (st, body) = call(&app, "POST", "/approvals", "key-approver", Some(&approval_body(&revoke_payload, &approval2, valid_assertion("alice-sub", &revoke_payload, now)))).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let (st, body) = call(&app, "POST", "/authorizations", "key-agent", Some(&json!({"promotion_payload": revoke_payload, "approval_id": "ha-iss-rev", "run_id": "run-iss"}))).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let revoked_auth = body["authorization"].clone();
    let revocation = sign_revocation(
        &build_revocation("rev-iss", TENANT, &[revoked_auth["payload"]["authorization_id"].as_str().unwrap()], &stamp(now - Duration::minutes(1))),
        &signer("revocations", &REVOKER, &t, now, &stamp(now - Duration::hours(3))),
    )
    .unwrap();
    record_revocation(&pool, TENANT, &revocation, &t, Times { now, key_time: now }).await.expect("revocation recorded");
    let (st, body) = call(&app, "POST", "/evidence", "key-agent", Some(&promotion_event("pr-iss-rev", &revoke_payload, Some(&revoked_auth), Some(&approval2_json)))).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["details"]["reason"], "authorization_revoked", "{body}");

    // 9b. A fully authorized promotion without a passed evaluation is refused by Core's prerequisites, and nothing is written.
    let noeval = full_payload("mv-noeval");
    let noeval_approval = approval_for(&noeval, "ha-noeval", "approver:alice", now + Duration::hours(2), &t, now);
    let noeval_json = json!({"envelope": noeval_approval.envelope, "payload": noeval_approval.payload});
    let (st, body) = call(&app, "POST", "/approvals", "key-approver", Some(&approval_body(&noeval, &noeval_approval, valid_assertion("alice-sub", &noeval, now)))).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let (st, body) = call(&app, "POST", "/authorizations", "key-agent", Some(&json!({"promotion_payload": noeval, "approval_id": "ha-noeval", "run_id": "run-iss"}))).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let noeval_auth = body["authorization"].clone();
    let (st, body) = call(&app, "POST", "/evidence", "key-agent", Some(&promotion_event("pr-noeval", &noeval, Some(&noeval_auth), Some(&noeval_json)))).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert!(body["error"]["details"]["reason"].as_str().unwrap_or_default().contains("passed evaluation_reported"), "{body}");
    // The approval was not consumed by the refused promotion: a later, prerequisite-satisfying promotion still works.
    post_prerequisites(&app, "key-agent", "key-approver", "mv-noeval", "run-iss").await;
    let (st, body) = call(&app, "POST", "/evidence", "key-agent", Some(&promotion_event("pr-noeval-2", &noeval, Some(&noeval_auth), Some(&noeval_json)))).await;
    assert_eq!(st, StatusCode::OK, "{body}");

    // 11. Approval revocation. Only the approver the approval names may revoke it; a revoked approval authorizes nothing and a
    //     promotion presenting an earlier authorization for it is refused; a consumed approval is not revocable.
    let rev_payload = full_payload("mv-rev-1");
    post_prerequisites(&app, "key-agent", "key-approver", "mv-rev-1", "run-iss").await;
    let rev_approval = approval_for(&rev_payload, "ha-rev-1", "approver:alice", now + Duration::hours(2), &t, now);
    let rev_json = json!({"envelope": rev_approval.envelope, "payload": rev_approval.payload});
    let (st, body) = call(&app, "POST", "/approvals", "key-approver", Some(&approval_body(&rev_payload, &rev_approval, valid_assertion("alice-sub", &rev_payload, now)))).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let (st, body) = call(&app, "POST", "/authorizations", "key-agent", Some(&json!({"promotion_payload": rev_payload, "approval_id": "ha-rev-1", "run_id": "run-iss"}))).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let rev_auth = body["authorization"].clone();
    // Bob is a registered approver but did not record this approval: he cannot revoke it.
    let (st, body) = call(&app, "POST", "/approval-revocations", "key-approver-bob", Some(&json!({"approval_id": "ha-rev-1", "identity_assertion": revocation_assertion("bob-sub", "ha-rev-1", now)}))).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["code"], "APPROVER_IMPERSONATION", "{body}");
    // A revocation without an identity assertion is refused.
    let (st, body) = call(&app, "POST", "/approval-revocations", "key-approver", Some(&json!({"approval_id": "ha-rev-1"}))).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"]["code"], "IDENTITY_REQUIRED", "{body}");
    // The approver who recorded it revokes it; repeating the revocation returns the same outcome.
    let (st, body) = call(&app, "POST", "/approval-revocations", "key-approver", Some(&json!({"approval_id": "ha-rev-1", "reason": "withdrawn", "identity_assertion": revocation_assertion("alice-sub", "ha-rev-1", now)}))).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["revoked"], true);
    let first_hash = body["record_hash"].as_str().unwrap().to_string();
    let (st, body) = call(&app, "POST", "/approval-revocations", "key-approver", Some(&json!({"approval_id": "ha-rev-1", "identity_assertion": revocation_assertion("alice-sub", "ha-rev-1", now)}))).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["record_hash"].as_str().unwrap(), first_hash, "a repeated revocation returns the first record");
    // A revoked approval issues nothing new.
    let (st, body) = call(&app, "POST", "/authorizations", "key-agent", Some(&json!({"promotion_payload": rev_payload, "approval_id": "ha-rev-1", "run_id": "run-iss"}))).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["code"], "APPROVAL_REVOKED", "{body}");
    // An authorization issued before the revocation does not promote once the approval is revoked.
    let (st, body) = call(&app, "POST", "/evidence", "key-agent", Some(&promotion_event("pr-rev-1", &rev_payload, Some(&rev_auth), Some(&rev_json)))).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["details"]["reason"], "approval_revoked", "{body}");

    // A consumed approval is not revocable: it authorized a promotion first.
    let cons_payload = full_payload("mv-cons-1");
    post_prerequisites(&app, "key-agent", "key-approver", "mv-cons-1", "run-iss").await;
    let cons_approval = approval_for(&cons_payload, "ha-cons-1", "approver:alice", now + Duration::hours(2), &t, now);
    let cons_json = json!({"envelope": cons_approval.envelope, "payload": cons_approval.payload});
    let (st, body) = call(&app, "POST", "/approvals", "key-approver", Some(&approval_body(&cons_payload, &cons_approval, valid_assertion("alice-sub", &cons_payload, now)))).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let (st, body) = call(&app, "POST", "/authorizations", "key-agent", Some(&json!({"promotion_payload": cons_payload, "approval_id": "ha-cons-1", "run_id": "run-iss"}))).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let cons_auth = body["authorization"].clone();
    let (st, body) = call(&app, "POST", "/evidence", "key-agent", Some(&promotion_event("pr-cons-1", &cons_payload, Some(&cons_auth), Some(&cons_json)))).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let (st, body) = call(&app, "POST", "/approval-revocations", "key-approver", Some(&json!({"approval_id": "ha-cons-1", "identity_assertion": revocation_assertion("alice-sub", "ha-cons-1", now)}))).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["code"], "APPROVAL_REVOCATION_REFUSED", "{body}");
    assert_eq!(body["error"]["details"]["reason"], "approval_consumed_not_revocable", "{body}");

    // 10. An expired approval authorizes nothing new.
    let expired_payload = full_payload("mv-expired");
    let expired_approval = approval_for(&expired_payload, "ha-iss-exp", "approver:alice", now - Duration::minutes(10), &t, now);
    let expired_json = json!({"envelope": expired_approval.envelope, "payload": expired_approval.payload});
    let (st, body) = call(&app, "POST", "/approvals", "key-approver", Some(&approval_body(&expired_payload, &expired_approval, valid_assertion("alice-sub", &expired_payload, now)))).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "an already-expired approval is refused at recording: {body}");
}
