//! Bundle digest versions through the real Core router. `aigov.bundle.v1` reproduces the digest recorded with the stated
//! historical inputs; `aigov.bundle.v2` is Core's canonical digest; unknown versions and incomplete v1 inputs are refused.

use aigov_audit::{build_app_state, build_router, bundle};
use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

async fn get(app: &axum::Router, uri: &str, key: &str) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("GET")
        .uri(uri)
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

#[tokio::test]
async fn bundle_digest_versions_are_explicit_and_historical_v1_is_reproduced() {
    let dir = tempfile::TempDir::new().unwrap();
    std::env::set_var("AIGOV_ENVIRONMENT", "dev");
    std::env::set_var("AIGOV_LEDGER_DIR", dir.path());
    std::env::set_var("AIGOV_API_KEYS", "key-a");
    std::env::set_var(
        "AIGOV_API_KEYS_JSON",
        json!({"key-a": "tenant-bv"}).to_string(),
    );
    let app = build_router(build_app_state().await.expect("core state"));

    let run = "run-digest";
    let event = json!({
        "event_id": "ev-d1", "event_type": "ai_discovery_reported", "ts_utc": "2026-12-23T10:00:00Z",
        "actor": "tester", "system": "digest-test", "run_id": run,
        "payload": { "ai_system_id": "sys-1", "model": "m" },
    });
    let req = Request::builder()
        .method("POST")
        .uri("/evidence")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, "Bearer key-a")
        .body(Body::from(event.to_string()))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(req).await.unwrap().status(),
        StatusCode::OK
    );

    // Canonical v2 is the default and says so.
    let (st, body) = get(&app, &format!("/bundle-hash?run_id={run}"), "key-a").await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["digest_version"], "aigov.bundle.v2");

    // v1 without its historical inputs is refused, not guessed.
    let (st, body) = get(
        &app,
        &format!("/bundle-hash?run_id={run}&digest_version=aigov.bundle.v1"),
        "key-a",
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "legacy_inputs_required");

    // An unknown version is refused.
    let (st, body) = get(
        &app,
        &format!("/bundle-hash?run_id={run}&digest_version=aigov.bundle.v9"),
        "key-a",
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "unsupported_digest_version");

    // v1 with the stated inputs reproduces the historical digest over this Core's ledger events.
    let ledger = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .find(|p| {
            p.extension().map(|x| x == "jsonl").unwrap_or(false)
                && !p.to_string_lossy().contains(".bak")
        })
        .expect("tenant ledger");
    let events = bundle::collect_events_for_run(&ledger.to_string_lossy(), run).expect("events");
    let events = bundle::canonicalize_evidence_events(events);
    let expected = bundle::bundle_sha256(
        run,
        "v0.5_legacy",
        "rust/audit_log__tenant-bv.jsonl",
        None,
        &events,
    );
    let (st, body) = get(
        &app,
        &format!("/bundle-hash?run_id={run}&digest_version=aigov.bundle.v1&legacy_policy_version=v0.5_legacy&legacy_log_label=rust/audit_log__tenant-bv.jsonl"),
        "key-a",
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["digest_version"], "aigov.bundle.v1");
    assert_eq!(
        body["bundle_sha256"], expected,
        "the historical digest is reproduced exactly"
    );
    assert_eq!(body["policy_version"], "v0.5_legacy");
}
