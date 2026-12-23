//! `/verify-log` and `/verify-immutable` through the real Core router. One process-wide configuration, so the scenarios
//! run in one test function. Each scenario reads the ledger file of the tenant the bearer key maps to.

use aigov_audit::{build_app_state, build_router};
use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

async fn get(app: &axum::Router, path: &str, key: &str) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("GET")
        .uri(path)
        .header(header::AUTHORIZATION, format!("Bearer {key}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn post_evidence(app: &axum::Router, key: &str, event: &Value) -> StatusCode {
    let req = Request::builder()
        .method("POST")
        .uri("/evidence")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {key}"))
        .body(Body::from(event.to_string()))
        .unwrap();
    app.clone().oneshot(req).await.unwrap().status()
}

fn event(id: &str, run: &str) -> Value {
    json!({
        "event_id": id,
        "event_type": "ai_discovery_reported",
        "ts_utc": "2026-12-23T10:00:00Z",
        "actor": "tester",
        "system": "verification-test",
        "run_id": run,
        "payload": { "ai_system_id": "sys-1", "model": "m" },
    })
}

fn tenant_ledger(dir: &std::path::Path, tenant: &str) -> std::path::PathBuf {
    std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .find(|p| {
            p.file_name()
                .map(|n| n.to_string_lossy().contains(tenant))
                .unwrap_or(false)
                && p.extension().map(|x| x == "jsonl").unwrap_or(false)
        })
        .unwrap_or_else(|| panic!("no ledger file for tenant {tenant} in {}", dir.display()))
}

#[tokio::test]
async fn verify_log_and_verify_immutable_are_tenant_scoped_and_refuse_tampering() {
    let dir = tempfile::TempDir::new().unwrap();
    std::env::set_var("AIGOV_ENVIRONMENT", "dev");
    std::env::set_var("AIGOV_LEDGER_DIR", dir.path());
    std::env::set_var("AIGOV_API_KEYS", "key-a,key-b");
    std::env::set_var(
        "AIGOV_API_KEYS_JSON",
        json!({"key-a": "tenant-a", "key-b": "tenant-b"}).to_string(),
    );
    std::env::remove_var("AIGOV_IMMUTABLE_BACKEND");
    let state = build_app_state().await.expect("core state");
    let app = build_router(state);

    // A clean tenant ledger verifies.
    assert_eq!(
        post_evidence(&app, "key-a", &event("ev-a-1", "run-a")).await,
        StatusCode::OK
    );
    let (st, body) = get(&app, "/verify-log", "key-a").await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["ok"], true);

    // Tenant B has no ledger of its own yet: it verifies its own (empty) history, not A's.
    let (st_b, _) = get(&app, "/verify-log", "key-b").await;
    assert_eq!(st_b, StatusCode::OK);

    // Tampering with A's ledger is refused for A, with the canonical chain code.
    let file = tenant_ledger(dir.path(), "tenant-a");
    let text = std::fs::read_to_string(&file).unwrap();
    std::fs::write(&file, text.replacen("sys-1", "sys-X", 1)).unwrap();
    let (st, body) = get(&app, "/verify-log", "key-a").await;
    assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(body["ok"], false);
    assert_eq!(body["code"], "CHAIN_INVALID");
    assert!(body["raw"].as_str().map(|r| !r.is_empty()).unwrap_or(false));
    // The untouched tenant is unaffected by A's tampering.
    let (st_b, _) = get(&app, "/verify-log", "key-b").await;
    assert_eq!(
        st_b,
        StatusCode::OK,
        "tenant B must not see tenant A's tampering"
    );

    // An unknown credential is refused before any ledger is read.
    let (st, _) = get(&app, "/verify-log", "key-unknown").await;
    assert!(
        st.is_client_error(),
        "unknown credential must be refused, got {st}"
    );

    // With no immutable backend configured, the immutable check refuses with its own code.
    let (st, body) = get(&app, "/verify-immutable", "key-b").await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "IMMUTABLE_BACKEND_DISABLED");
}
