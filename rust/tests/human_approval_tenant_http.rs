//! Decision B, in-process HTTP: generic evidence never establishes a human approval, in any tenant. A generic `human_approved` is refused
//! with APPROVAL_LIFECYCLE_REQUIRED before anything is recorded, whoever it names. Tenant validation of approvals is in the lifecycle
//! (`approval_api::register_approval`, tenant-scoped human binding), which the engine's tests exercise.
//!
//! Runs the real router with synthetic keys. This file is its own test binary because it sets the process environment.

use aigov_audit::{build_app_state, build_router};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

const KEY_A: &str = "test-key-approval-tenant-a-0001";
const KEY_B: &str = "test-key-approval-tenant-b-0002";

async fn send(app: &axum::Router, uri: &str, key: &str, body: &Value) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("POST")
        .uri(uri)
        .header("Authorization", format!("Bearer {key}"))
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(body).unwrap()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.expect("response");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(json!({})))
}

fn approval(run_id: &str, event_id: &str, names_tenant: &str) -> Value {
    json!({
        "event_id": event_id,
        "event_type": "human_approved",
        "ts_utc": "2026-01-01T00:00:01Z",
        "actor": "approver",
        "system": "test",
        "run_id": run_id,
        "payload": { "decision": "approve", "scope": "tool_execution", "tool_call_id": "call-1", "tenant_id": names_tenant }
    })
}

#[tokio::test]
async fn a_generic_human_approval_is_refused_in_every_tenant_and_records_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::env::set_var("AIGOV_LEDGER_DIR", dir.path());
    std::env::set_var("AIGOV_API_KEYS", format!("{KEY_A},{KEY_B}"));
    std::env::set_var("AIGOV_API_KEYS_JSON", format!(r#"{{"{KEY_A}":"tenant-a","{KEY_B}":"tenant-b"}}"#));
    std::env::set_var("AIGOV_ENVIRONMENT", "dev");
    std::env::set_var("AIGOV_POLICY_DIR", env!("CARGO_MANIFEST_DIR"));
    std::env::set_var("AIGOV_POLICY_FILE", concat!(env!("CARGO_MANIFEST_DIR"), "/policy.dev.json"));
    std::env::set_var("AIGOV_API_USAGE_STORE", "memory");
    std::env::remove_var("AIGOV_DATABASE_URL");
    std::env::remove_var("DATABASE_URL");
    let app = build_router(build_app_state().await.expect("app state"));

    // Tenant A's credential records a generic approval that names tenant B: refused by the lifecycle code, nothing recorded.
    let (status, body) = send(&app, "/evidence", KEY_A, &approval("run-tenant-check", "ev-cross", "tenant-b")).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["code"], json!("APPROVAL_LIFECYCLE_REQUIRED"), "{body}");

    // The same generic approval, naming its own tenant, is refused the same way: tenant naming does not create an approval.
    let (status, body) = send(&app, "/evidence", KEY_A, &approval("run-tenant-check", "ev-own", "tenant-a")).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["code"], json!("APPROVAL_LIFECYCLE_REQUIRED"), "{body}");

    // Nothing was recorded for the run.
    let (status, _body) = send(&app, "/bundle?run_id=run-tenant-check", KEY_A, &json!({})).await;
    assert_ne!(status, StatusCode::OK, "a refused approval must not create a run");
}
