//! `GET /evidence-records/{run_id}` through the real Core router, on the file ledger: a tenant-scoped snapshot whose records and
//! ledger head come from one read, a digest Core computes, and the same refusals for other tenants and unknown runs.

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
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn post(app: &axum::Router, key: &str, event: &Value) -> StatusCode {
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
    json!({"event_id": id, "event_type": "ai_discovery_reported", "ts_utc": "2026-12-25T10:00:00Z", "actor": "tester",
        "system": "records-test", "run_id": run, "payload": {"ai_system_id": "sys-1", "model": "m"}})
}

#[tokio::test]
async fn evidence_records_are_tenant_scoped_and_come_from_one_snapshot() {
    let dir = tempfile::TempDir::new().unwrap();
    std::env::set_var("AIGOV_ENVIRONMENT", "dev");
    std::env::set_var("AIGOV_LEDGER_DIR", dir.path());
    std::env::set_var("AIGOV_API_KEYS", "rec-key-a,rec-key-b");
    std::env::set_var("AIGOV_API_KEYS_JSON", json!({"rec-key-a": "rec-tenant-a", "rec-key-b": "rec-tenant-b"}).to_string());
    let app = build_router(build_app_state().await.expect("core state"));

    assert_eq!(post(&app, "rec-key-a", &event("rec-a-1", "rec-run-1")).await, StatusCode::OK);
    assert_eq!(post(&app, "rec-key-a", &event("rec-a-2", "rec-run-1")).await, StatusCode::OK);
    assert_eq!(post(&app, "rec-key-a", &event("rec-a-3", "rec-run-2")).await, StatusCode::OK);

    // The run's records, in order, with the ledger head and the events digest.
    let (st, body) = get(&app, "/evidence-records/rec-run-1", "rec-key-a").await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["schema_version"], "aigov.evidence_records.v1");
    let records = body["records"].as_array().unwrap();
    assert_eq!(records.len(), 2, "only this run's records: {body}");
    assert_eq!(records[0]["event"]["event_id"], "rec-a-1");
    assert_eq!(records[1]["event"]["event_id"], "rec-a-2");
    assert!(records.iter().all(|r| r["record_hash"].as_str().map(|h| !h.is_empty()).unwrap_or(false)));
    // The head is the last record of the whole ledger (run 2's record is last), not of this run.
    let head_hash = body["ledger_head"]["record_hash"].as_str().unwrap().to_string();
    let (_, run2) = get(&app, "/evidence-records/rec-run-2", "rec-key-a").await;
    assert_eq!(run2["records"][0]["record_hash"].as_str().unwrap(), head_hash, "the head is the ledger's last record");
    let digest = body["events_content_sha256"].as_str().unwrap().to_string();
    assert_eq!(digest.len(), 64);
    let (_, again) = get(&app, "/evidence-records/rec-run-1", "rec-key-a").await;
    assert_eq!(again["events_content_sha256"].as_str().unwrap(), digest, "the digest is deterministic");

    // Another tenant cannot read this run, and an unknown run is refused with Core's run_not_found shape.
    let (st, body) = get(&app, "/evidence-records/rec-run-1", "rec-key-b").await;
    assert_eq!(st, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["code"], "run_not_found");
    let (st, body) = get(&app, "/evidence-records/rec-never", "rec-key-a").await;
    assert_eq!(st, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["code"], "run_not_found");

    // An unknown credential is refused before any ledger is read.
    let (st, _) = get(&app, "/evidence-records/rec-run-1", "rec-key-unknown").await;
    assert!(st.is_client_error(), "got {st}");
}
