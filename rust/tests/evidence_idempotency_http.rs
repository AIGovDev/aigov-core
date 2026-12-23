//! Evidence ingestion idempotency on the filesystem ledger, through the real router. An identical retry returns the original
//! committed record with `duplicate: true` and writes nothing; a different request under the same event_id is refused;
//! concurrent identical requests write once; a restart recognizes the retry; records written before digests were stored are
//! refused rather than guessed; tenants never see each other's event ids.

use aigov_audit::{audit_store, build_app_state, build_router};
use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

async fn post(app: &axum::Router, key: &str, event: &Value) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("POST")
        .uri("/evidence")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {key}"))
        .body(Body::from(event.to_string()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn event(id: &str, run: &str, model: &str) -> Value {
    json!({
        "event_id": id, "event_type": "ai_discovery_reported", "ts_utc": "2026-12-23T10:00:00Z",
        "actor": "tester", "system": "idempotency-test", "run_id": run,
        "payload": { "ai_system_id": "sys-1", "model": model },
    })
}

fn ledger_file(dir: &std::path::Path, tenant: &str) -> std::path::PathBuf {
    std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .find(|p| {
            let n = p.file_name().unwrap().to_string_lossy().to_string();
            n.contains(tenant) && n.ends_with(".jsonl") && !n.contains(".bak")
        })
        .unwrap_or_else(|| dir.join(format!("audit_log__{tenant}.jsonl")))
}

fn lines(path: &std::path::Path) -> usize {
    std::fs::read_to_string(path)
        .map(|t| t.lines().count())
        .unwrap_or(0)
}

#[tokio::test]
async fn evidence_retries_are_idempotent_and_conflicts_are_refused_on_the_filesystem_ledger() {
    let dir = tempfile::TempDir::new().unwrap();
    std::env::set_var("AIGOV_ENVIRONMENT", "dev");
    std::env::set_var("AIGOV_LEDGER_DIR", dir.path());
    std::env::set_var("AIGOV_API_KEYS", "key-idem-a,key-idem-b,key-idem-legacy");
    std::env::set_var(
        "AIGOV_API_KEYS_JSON",
        json!({"key-idem-a": "tenant-idem-a", "key-idem-b": "tenant-idem-b", "key-idem-legacy": "tenant-legacy"}).to_string(),
    );
    let app = build_router(build_app_state().await.expect("core state"));
    let file_a = ledger_file(dir.path(), "tenant-idem-a");

    // First write, then an identical retry (the ambiguous-failure case): the original record, nothing new.
    let ev = event("ev-idem-1", "run-idem", "m1");
    let (st, first) = post(&app, "key-idem-a", &ev).await;
    assert_eq!(st, StatusCode::OK, "{first}");
    let original = first["record_hash"].as_str().unwrap().to_string();
    let after_first = lines(&file_a);
    let (st, retry) = post(&app, "key-idem-a", &ev).await;
    assert_eq!(st, StatusCode::OK, "{retry}");
    assert_eq!(retry["duplicate"], true);
    assert_eq!(
        retry["record_hash"], original,
        "the original committed record is returned"
    );
    assert!(
        retry.get("execution_authorization").is_none(),
        "a retry never carries an authorization"
    );
    assert_eq!(
        lines(&file_a),
        after_first,
        "an identical retry writes nothing"
    );

    // Same event_id, different content: refused, and nothing is written.
    let (st, conflict) = post(&app, "key-idem-a", &event("ev-idem-1", "run-idem", "m2")).await;
    assert_eq!(st, StatusCode::CONFLICT, "{conflict}");
    assert_eq!(conflict["error"]["code"], "DUPLICATE_EVENT_ID");
    assert_eq!(lines(&file_a), after_first);

    // Concurrent identical requests: exactly one write, and every caller gets the same record.
    let ev2 = event("ev-idem-race", "run-idem", "m3");
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let app = app.clone();
        let ev2 = ev2.clone();
        tasks.push(tokio::spawn(
            async move { post(&app, "key-idem-a", &ev2).await },
        ));
    }
    let mut hashes = std::collections::BTreeSet::new();
    let mut fresh = 0;
    for t in tasks {
        let (st, body) = t.await.unwrap();
        assert_eq!(st, StatusCode::OK, "{body}");
        if body.get("duplicate").is_none() {
            fresh += 1;
        }
        hashes.insert(body["record_hash"].as_str().unwrap().to_string());
    }
    assert_eq!(fresh, 1, "exactly one request writes the record");
    assert_eq!(
        hashes.len(),
        1,
        "every caller gets the same committed record"
    );
    assert_eq!(lines(&file_a), after_first + 1);

    // Tenant isolation: another tenant may use the same event_id for its own record.
    let (st, other) = post(&app, "key-idem-b", &ev).await;
    assert_eq!(st, StatusCode::OK, "{other}");
    assert!(
        other.get("duplicate").is_none(),
        "tenant B's event is its own, not a duplicate of tenant A's"
    );
    assert_eq!(
        lines(&file_a),
        after_first + 1,
        "tenant A's ledger is untouched by tenant B"
    );

    // A record written before digests were stored, in the pre-digest format, is refused rather than guessed.
    let legacy_file = ledger_file(dir.path(), "tenant-legacy");
    let legacy: aigov_audit::schema::EvidenceEvent =
        serde_json::from_value(event("ev-legacy", "run-legacy", "m")).unwrap();
    audit_store::append_record(&legacy_file.to_string_lossy(), legacy).expect("legacy append");
    let legacy_before = lines(&legacy_file);
    let (st, body) = post(
        &app,
        "key-idem-legacy",
        &event("ev-legacy", "run-legacy", "m"),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "DUPLICATE_EVENT_ID");
    assert_eq!(lines(&legacy_file), legacy_before);
}

/// Restart safety at the ledger: the duplicate is recognized from what is on disk, not from in-memory state. Each append
/// below reads the run index and the ledger afresh, as a restarted process would.
#[test]
fn a_retry_is_recognized_from_the_ledger_on_disk_after_a_restart() {
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("audit_log__restart.jsonl");
    let ev: aigov_audit::schema::EvidenceEvent =
        serde_json::from_value(event("ev-restart", "run-restart", "m")).unwrap();
    let (first, _) = audit_store::append_record_idempotent(
        &path.to_string_lossy(),
        ev.clone(),
        "digest-1",
        &|_| Ok(()),
    )
    .expect("first append");
    assert_eq!(first.request_digest.as_deref(), Some("digest-1"));
    let before = lines(&path);

    match audit_store::append_record_idempotent(
        &path.to_string_lossy(),
        ev,
        "digest-1",
        &|_| Ok(()),
    ) {
        Err(audit_store::CheckedAppendError::Duplicate(d)) => {
            assert_eq!(d.record_hash, first.record_hash);
            assert_eq!(d.request_digest.as_deref(), Some("digest-1"));
        }
        other => panic!("expected a duplicate, got {other:?}"),
    }
    assert_eq!(lines(&path), before, "a duplicate writes nothing");
    assert!(audit_store::verify_chain(&path.to_string_lossy()).is_ok());
}
