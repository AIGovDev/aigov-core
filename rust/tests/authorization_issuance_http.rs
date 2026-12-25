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
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

const APPROVER: ([u8; 32], [u8; 32]) = ([0xa1; 32], [0xa2; 32]);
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

    let payload = json!({"ai_system_id": "sys-1", "model_version_id": "mv-iss"});
    let approval = approval_for(&payload, "ha-iss-1", "alice", now + Duration::hours(2), &t, now);
    let approval_json = json!({"envelope": approval.envelope, "payload": approval.payload});

    // 1. An approver credential records the approval in its own name.
    let (st, body) = call(&app, "POST", "/approvals", "key-approver", Some(&json!({"promotion_payload": payload, "approval": approval_json}))).await;
    assert_eq!(st, StatusCode::OK, "{body}");

    // 2. Impersonation: bob's credential may not record an approval signed in alice's name.
    let (st, body) = call(&app, "POST", "/approvals", "key-approver-bob", Some(&json!({"promotion_payload": payload, "approval": approval_json}))).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["code"], "APPROVER_IMPERSONATION");

    // 3. The agent may not record an approval; an approver may not request an authorization.
    let (st, body) = call(&app, "POST", "/approvals", "key-agent", Some(&json!({"promotion_payload": payload, "approval": approval_json}))).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["code"], "ROLE_NOT_PERMITTED");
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
    let revoke_payload = json!({"ai_system_id": "sys-1", "model_version_id": "mv-revoked"});
    let approval2 = approval_for(&revoke_payload, "ha-iss-rev", "alice", now + Duration::hours(2), &t, now);
    let approval2_json = json!({"envelope": approval2.envelope, "payload": approval2.payload});
    let (st, body) = call(&app, "POST", "/approvals", "key-approver", Some(&json!({"promotion_payload": revoke_payload, "approval": approval2_json}))).await;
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

    // 10. An expired approval authorizes nothing new.
    let expired_payload = json!({"ai_system_id": "sys-1", "model_version_id": "mv-expired"});
    let expired_approval = approval_for(&expired_payload, "ha-iss-exp", "alice", now - Duration::minutes(10), &t, now);
    let expired_json = json!({"envelope": expired_approval.envelope, "payload": expired_approval.payload});
    let (st, body) = call(&app, "POST", "/approvals", "key-approver", Some(&json!({"promotion_payload": expired_payload, "approval": expired_json}))).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "an already-expired approval is refused at recording: {body}");
}
