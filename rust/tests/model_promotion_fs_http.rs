//! The filesystem backend does not enforce hybrid authorization, so it refuses `model_promoted` rather than authorize it weaker.
//! The refusal is explicit, and nothing is written. Ordinary evidence still works on this backend.

use aigov_audit::{build_app_state, build_router};
use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

async fn post(app: &axum::Router, key: &str, event: &Value) -> (StatusCode, Value) {
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/evidence")
                .header(header::AUTHORIZATION, format!("Bearer {key}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(event.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

#[tokio::test]
async fn the_filesystem_backend_refuses_model_promotion_explicitly_and_writes_nothing() {
    let dir = tempfile::TempDir::new().unwrap();
    std::env::set_var("AIGOV_ENVIRONMENT", "dev");
    std::env::set_var("AIGOV_LEDGER_DIR", dir.path());
    std::env::remove_var("AIGOV_LEDGER_BACKEND");
    std::env::set_var("AIGOV_API_KEYS", "key-fs-agent");
    std::env::set_var("AIGOV_API_KEYS_JSON", json!({"key-fs-agent": "tenant-fs"}).to_string());
    let app = build_router(build_app_state().await.expect("core state"));

    // Ordinary evidence is accepted on the filesystem backend.
    let discovery = json!({"event_id": "fs-ok", "event_type": "ai_discovery_reported", "ts_utc": "2026-12-25T10:00:00Z", "actor": "a", "system": "s", "run_id": "run-fs", "payload": {"ai_system_id": "sys-1", "model": "m"}});
    let (st, body) = post(&app, "key-fs-agent", &discovery).await;
    assert_eq!(st, StatusCode::OK, "{body}");

    // A promotion is refused with the backend reason, and no record is written.
    let promotion = json!({"event_id": "fs-promote", "event_type": "model_promoted", "ts_utc": "2026-12-25T10:00:01Z", "actor": "a", "system": "s", "run_id": "run-fs", "payload": {"ai_system_id": "sys-1", "model_version_id": "mv-1", "approval": {"envelope": {}, "payload": {}}, "authorization": {"envelope": {}, "payload": {}}}});
    let (st, body) = post(&app, "key-fs-agent", &promotion).await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"]["code"], "AUTHORIZATION_UNAVAILABLE", "{body}");
    let text = std::fs::read_to_string(dir.path().join("audit_log__tenant-fs.jsonl")).unwrap_or_default();
    assert!(!text.contains("fs-promote"), "the refused promotion is not in the ledger");
}
