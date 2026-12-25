//! `model_promoted` through the public HTTP ingest, on the PostgreSQL ledger, against the hybrid authorization layer (Phase 4).
//! One process-wide configuration (principals, keys, trust root), so every scenario runs in this one test. The approval is
//! recorded by AIGov Core's own approval path (pg_authorization::record_approval); the promotion arrives over HTTP and must
//! reach the authoritative commit boundary, where it verifies, consumes the approval and persists, or is refused.
//! Requires AIGOV_TEST_PG_ADMIN_URL (a disposable database). Run with --ignored.

mod common;

use aigov_audit::authorization_hybrid::{
    args_binding, build_approval, build_authorization, build_revocation, sign_approval,
    sign_authorization, sign_revocation, AuthorizationFields, Signed, Times,
};
use aigov_audit::build_app_state;
use aigov_audit::build_router;
use aigov_audit::crypto_trust::{load_trust, public_keys_for_seeds, TrustStore};
use aigov_audit::ledger_checkpoint::CheckpointSigner;
use aigov_audit::pg_authorization::{record_approval, record_revocation};
use aigov_audit::authorization_hybrid::Action;
use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{Duration, Utc};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

const CORE: ([u8; 32], [u8; 32]) = ([0x81; 32], [0x82; 32]);
const APPROVER: ([u8; 32], [u8; 32]) = ([0x83; 32], [0x84; 32]);
const REVOKER: ([u8; 32], [u8; 32]) = ([0x85; 32], [0x86; 32]);
const AUDIENCE: &str = "model-promotion";

fn key(seeds: ([u8; 32], [u8; 32]), purpose: &str, tenants: &[&str]) -> Value {
    let (e, m) = public_keys_for_seeds(&seeds.0, &seeds.1).unwrap();
    json!({"profile": "hybrid-v1", "ed25519_public_key_base64": STANDARD.encode(e), "ml_dsa_65_public_key_base64": STANDARD.encode(m), "purposes": [purpose], "tenants": tenants, "active_from_utc": "2020-01-01T00:00:00Z", "active_until_utc": null, "revoked_at_utc": null})
}

fn trust_document() -> Value {
    json!({"schema": "aigov.crypto_trust.v3", "issuers": [
        {"issuer_id": "core", "keys": [key(CORE, "execution_authorization", &["tenant-m1"])]},
        {"issuer_id": "approvals", "keys": [key(APPROVER, "human_approval", &["tenant-m1"])]},
        {"issuer_id": "revocations", "keys": [key(REVOKER, "authorization_revocation", &["tenant-m1"])]},
    ]})
}

fn trust() -> TrustStore {
    load_trust(&trust_document()).unwrap()
}

fn signer<'a>(issuer: &'a str, seeds: &'a ([u8; 32], [u8; 32]), t: &'a TrustStore, now: chrono::DateTime<Utc>) -> CheckpointSigner<'a> {
    CheckpointSigner {
        issuer_id: issuer,
        signer: issuer,
        created_at_utc: Box::leak(stamp(now - Duration::hours(3)).into_boxed_str()),
        ed25519_seed: &seeds.0,
        ml_dsa_65_seed: &seeds.1,
        trust: t,
        now,
    }
}

fn stamp(t: chrono::DateTime<Utc>) -> String {
    t.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

/// A complete, valid promotion for `id`: an approval (approver alice, tool model_promoted) and an authorization linked to it.
/// `auth_offset` and `auth_expiry` let a scenario make the authorization expired without changing the rest.
struct Artifacts {
    approval: Signed,
    authorization: Signed,
    payload: Value,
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

fn artifacts(id: &str, auth_id: &str, t: &TrustStore, now: chrono::DateTime<Utc>, auth_issued: chrono::DateTime<Utc>, auth_expires: chrono::DateTime<Utc>) -> Artifacts {
    artifacts_for(id, auth_id, t, now, auth_issued, auth_expires, "model_promoted", AUDIENCE)
}

/// As `artifacts`, for an explicit tool and executor audience. A correctly signed artifact for another action or executor must
/// still be refused, because the verifier compares it with the server's own context.
#[allow(clippy::too_many_arguments)]
fn artifacts_for(id: &str, auth_id: &str, t: &TrustStore, now: chrono::DateTime<Utc>, auth_issued: chrono::DateTime<Utc>, auth_expires: chrono::DateTime<Utc>, tool: &str, audience: &str) -> Artifacts {
    let payload = full_payload(&format!("mv-{id}"));
    let hash = args_binding(&payload).unwrap();
    let approval_id = format!("ha-{id}");
    let approval = sign_approval(
        &build_approval(&approval_id, "tenant-m1", "alice", tool, &hash, &stamp(now - Duration::hours(2)), &stamp(now + Duration::hours(4))),
        &signer("approvals", &APPROVER, t, now),
    )
    .unwrap();
    let authorization = sign_authorization(
        &build_authorization(&AuthorizationFields {
            authorization_id: auth_id,
            tenant: "tenant-m1",
            run_id: "run-m1",
            tool_name: tool,
            args_binding_hash: &hash,
            executor_audience: audience,
            approval_id: &approval_id,
            issued_at_utc: &stamp(auth_issued),
            expires_at_utc: &stamp(auth_expires),
        }),
        &signer("core", &CORE, t, now),
    )
    .unwrap();
    Artifacts { approval, authorization, payload }
}

fn event(id: &str, payload: &Value, a: Option<&Artifacts>) -> Value {
    let mut p = payload.clone();
    if let Some(a) = a {
        p["authorization"] = json!({"envelope": a.authorization.envelope, "payload": a.authorization.payload});
        p["approval"] = json!({"envelope": a.approval.envelope, "payload": a.approval.payload});
    }
    json!({"event_id": id, "event_type": "model_promoted", "ts_utc": stamp(Utc::now()), "actor": "agent", "system": "promotion-test", "run_id": "run-m1", "payload": p})
}

async fn post(app: &axum::Router, key: &str, body: &Value) -> (StatusCode, Value) {
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/evidence")
                .header(header::AUTHORIZATION, format!("Bearer {key}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn promotions(pool: &sqlx::PgPool, tenant: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM ledger_events WHERE tenant_id = $1 AND event_type = 'model_promoted'")
        .bind(tenant)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn model_promotion_over_http_is_authorized_only_by_the_hybrid_layer_at_the_commit_boundary() {
    let url = common::fresh_database_url().await.expect("AIGOV_TEST_PG_ADMIN_URL");
    let dir = tempfile::TempDir::new().unwrap();
    let trust_path = dir.path().join("trust.json");
    std::fs::write(&trust_path, trust_document().to_string()).unwrap();
    std::env::set_var("AIGOV_ENVIRONMENT", "dev");
    std::env::set_var("AIGOV_LEDGER_BACKEND", "postgres");
    std::env::set_var("AIGOV_DATABASE_URL", &url);
    std::env::set_var("AIGOV_DB_DURABILITY", "single_node");
    std::env::set_var("AIGOV_AUTO_MIGRATE", "true");
    std::env::set_var("AIGOV_LEDGER_DIR", dir.path());
    std::env::set_var("AIGOV_POLICY_DIR", env!("CARGO_MANIFEST_DIR"));
    std::env::set_var("AIGOV_API_USAGE_STORE", "memory");
    std::env::set_var("AIGOV_API_KEYS", "key-m1-agent,key-m1-approver");
    std::env::set_var(
        "AIGOV_API_KEYS_JSON",
        json!({"key-m1-agent": "tenant-m1", "key-m1-approver": "tenant-m1"}).to_string(),
    );
    std::env::set_var(
        "AIGOV_PRINCIPALS_JSON",
        json!({
            "key-m1-agent": {"principal": "agent:promoter", "identity": "promoter", "role": "agent", "tenant": "tenant-m1"},
            "key-m1-approver": {"principal": "approver:alice", "identity": "alice", "role": "approver", "tenant": "tenant-m1"},
        })
        .to_string(),
    );
    std::env::set_var("AIGOV_AUTHORIZATION_TRUST_FILE", trust_path.to_string_lossy().to_string());
    std::env::set_var("AIGOV_EXECUTOR_AUDIENCE", AUDIENCE);

    let pool = aigov_audit::db::init_pool_from_env().await.expect("pool");
    let t = trust();
    let now = Utc::now();
    let app = build_router(build_app_state().await.expect("core state"));
    for mv in ["mv-ok", "mv-forge", "mv-exp", "mv-rev", "mv-bind", "mv-other", "mv-notrust", "mv-otherexec", "mv-othertool", "mv-race"] {
        post_prerequisites(&app, "key-m1-agent", "key-m1-approver", mv, "run-m1").await;
    }
    let tenant = "tenant-m1";

    // Record each approval through Core's approval path, as the approval process does.
    let good = artifacts("ok", "auth-ok", &t, now, now - Duration::minutes(5), now + Duration::hours(1));
    record_approval(&pool, tenant, &good.approval, &t, Times { now, key_time: now }, &Action { tenant, tool_name: "model_promoted", args_binding_hash: &args_binding(&good.payload).unwrap(), executor_audience: AUDIENCE }).await.expect("approval recorded");

    // A. A valid, correctly scoped promotion is authorized and recorded.
    let (st, body) = post(&app, "key-m1-agent", &event("pr-ok", &good.payload, Some(&good))).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["ok"], true);
    let record = body["record_hash"].as_str().unwrap().to_string();
    assert!(body.get("execution_authorization").is_none(), "no authorization is reissued");
    assert_eq!(promotions(&pool, tenant).await, 1);

    // B. An identical retry returns the original record and writes nothing.
    let (st, retry) = post(&app, "key-m1-agent", &event("pr-ok", &good.payload, Some(&good))).await;
    assert_eq!(st, StatusCode::OK, "{retry}");
    assert_eq!(retry["duplicate"], true);
    assert_eq!(retry["record_hash"], record.as_str());
    assert_eq!(promotions(&pool, tenant).await, 1);

    // C. The same approval, a second promotion: consumed, refused, nothing written.
    let (st, body) = post(&app, "key-m1-agent", &event("pr-again", &good.payload, Some(&good))).await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "APPROVAL_CONSUMED");
    assert_eq!(promotions(&pool, tenant).await, 1);

    // D. Missing authorization: refused before the commit boundary.
    let (st, body) = post(&app, "key-m1-agent", &event("pr-none", &good.payload, None)).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["code"], "AUTHORIZATION_MISSING");
    assert_eq!(promotions(&pool, tenant).await, 1);

    // E. A forged authorization (payload changed after signing): the signature no longer covers it.
    let forged_base = artifacts("forge", "auth-forge", &t, now, now - Duration::minutes(5), now + Duration::hours(1));
    record_approval(&pool, tenant, &forged_base.approval, &t, Times { now, key_time: now }, &Action { tenant, tool_name: "model_promoted", args_binding_hash: &args_binding(&forged_base.payload).unwrap(), executor_audience: AUDIENCE }).await.unwrap();
    let mut forged = forged_base;
    forged.authorization.payload["executor_audience"] = json!("someone-else");
    let (st, body) = post(&app, "key-m1-agent", &event("pr-forged", &forged.payload, Some(&forged))).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["code"], "AUTHORIZATION_REFUSED");
    assert_eq!(promotions(&pool, tenant).await, 1);

    // F. An expired authorization (linked to a still-valid approval).
    let expired = artifacts("exp", "auth-exp", &t, now, now - Duration::hours(2), now - Duration::hours(1));
    record_approval(&pool, tenant, &expired.approval, &t, Times { now, key_time: now }, &Action { tenant, tool_name: "model_promoted", args_binding_hash: &args_binding(&expired.payload).unwrap(), executor_audience: AUDIENCE }).await.unwrap();
    let (st, body) = post(&app, "key-m1-agent", &event("pr-exp", &expired.payload, Some(&expired))).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["details"]["reason"], "authorization_expired", "{body}");
    assert_eq!(promotions(&pool, tenant).await, 1);

    // G. A revoked authorization: the revocation is committed first, then the promotion is refused.
    let rev_base = artifacts("rev", "auth-rev", &t, now, now - Duration::minutes(5), now + Duration::hours(1));
    record_approval(&pool, tenant, &rev_base.approval, &t, Times { now, key_time: now }, &Action { tenant, tool_name: "model_promoted", args_binding_hash: &args_binding(&rev_base.payload).unwrap(), executor_audience: AUDIENCE }).await.unwrap();
    let revocation = sign_revocation(&build_revocation("rev-auth-rev", tenant, &["auth-rev"], &stamp(now - Duration::minutes(1))), &signer("revocations", &REVOKER, &t, now)).unwrap();
    record_revocation(&pool, tenant, &revocation, &t, Times { now, key_time: now }).await.expect("revocation recorded");
    let (st, body) = post(&app, "key-m1-agent", &event("pr-rev", &rev_base.payload, Some(&rev_base))).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["details"]["reason"], "authorization_revoked", "{body}");
    assert_eq!(promotions(&pool, tenant).await, 1);

    // H. Tampered binding: the arguments differ from the ones the authorization binds to.
    let bind = artifacts("bind", "auth-bind", &t, now, now - Duration::minutes(5), now + Duration::hours(1));
    record_approval(&pool, tenant, &bind.approval, &t, Times { now, key_time: now }, &Action { tenant, tool_name: "model_promoted", args_binding_hash: &args_binding(&bind.payload).unwrap(), executor_audience: AUDIENCE }).await.unwrap();
    let mut changed = bind.payload.clone();
    changed["model_version_id"] = json!("mv-other");
    let (st, body) = post(&app, "key-m1-agent", &event("pr-bind", &changed, Some(&bind))).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["details"]["reason"], "argument_mismatch", "{body}");

    // I. An approver credential cannot promote: the role may not post model_promoted.
    let (st, body) = post(&app, "key-m1-approver", &event("pr-role", &good.payload, Some(&good))).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["code"], "ROLE_NOT_PERMITTED", "{body}");

    // J. Missing trust root: fail closed, nothing written.
    std::env::remove_var("AIGOV_AUTHORIZATION_TRUST_FILE");
    let fresh = artifacts("notrust", "auth-notrust", &t, now, now - Duration::minutes(5), now + Duration::hours(1));
    record_approval(&pool, tenant, &fresh.approval, &t, Times { now, key_time: now }, &Action { tenant, tool_name: "model_promoted", args_binding_hash: &args_binding(&fresh.payload).unwrap(), executor_audience: AUDIENCE }).await.unwrap();
    let (st, body) = post(&app, "key-m1-agent", &event("pr-notrust", &fresh.payload, Some(&fresh))).await;
    std::env::set_var("AIGOV_AUTHORIZATION_TRUST_FILE", trust_path.to_string_lossy().to_string());
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"]["code"], "AUTHORIZATION_UNAVAILABLE");
    assert_eq!(promotions(&pool, tenant).await, 1);

    // K. Correctly signed artifacts that name another executor, or another action, are refused: the verifier compares them with
    // the server's own execution context, not with what the artifact claims.
    let other_exec = artifacts_for("otherexec", "auth-otherexec", &t, now, now - Duration::minutes(5), now + Duration::hours(1), "model_promoted", "some-other-executor");
    record_approval(&pool, tenant, &other_exec.approval, &t, Times { now, key_time: now }, &Action { tenant, tool_name: "model_promoted", args_binding_hash: &args_binding(&other_exec.payload).unwrap(), executor_audience: "some-other-executor" }).await.unwrap();
    let (st, body) = post(&app, "key-m1-agent", &event("pr-otherexec", &other_exec.payload, Some(&other_exec))).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["details"]["reason"], "audience_mismatch", "{body}");
    let other_tool = artifacts_for("othertool", "auth-othertool", &t, now, now - Duration::minutes(5), now + Duration::hours(1), "write_file", AUDIENCE);
    record_approval(&pool, tenant, &other_tool.approval, &t, Times { now, key_time: now }, &Action { tenant, tool_name: "write_file", args_binding_hash: &args_binding(&other_tool.payload).unwrap(), executor_audience: AUDIENCE }).await.unwrap();
    let (st, body) = post(&app, "key-m1-agent", &event("pr-othertool", &other_tool.payload, Some(&other_tool))).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["details"]["reason"], "action_mismatch", "{body}");
    assert_eq!(promotions(&pool, tenant).await, 1);

    // K. Concurrency: eight promotions race for one approval; exactly one is recorded.
    let race = artifacts("race", "auth-race", &t, now, now - Duration::minutes(5), now + Duration::hours(1));
    record_approval(&pool, tenant, &race.approval, &t, Times { now, key_time: now }, &Action { tenant, tool_name: "model_promoted", args_binding_hash: &args_binding(&race.payload).unwrap(), executor_audience: AUDIENCE }).await.unwrap();
    let mut tasks = Vec::new();
    for i in 0..8 {
        let app = app.clone();
        let body = event(&format!("pr-race-{i}"), &race.payload, Some(&race));
        tasks.push(tokio::spawn(async move { post(&app, "key-m1-agent", &body).await }));
    }
    let mut won = 0;
    for task in tasks {
        let (st, body) = task.await.unwrap();
        if st == StatusCode::OK {
            won += 1;
        } else {
            assert_eq!(st, StatusCode::CONFLICT, "{body}");
        }
    }
    assert_eq!(won, 1, "exactly one promotion consumes the approval");
    assert_eq!(promotions(&pool, tenant).await, 2);
}
