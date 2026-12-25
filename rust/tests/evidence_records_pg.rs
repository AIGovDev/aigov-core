//! `/evidence-records` snapshots on PostgreSQL under concurrent appends. A writer appends through the real HTTP router while a reader
//! takes snapshots straight from the database. Every snapshot must be internally consistent: its head is never older than its
//! records, its records are in sequence order, and each record's hash is the hash of its own chain link and event.
//! Requires AIGOV_TEST_PG_ADMIN_URL (disposable server). Run with --include-ignored, as the other PostgreSQL suites.

mod common;

use aigov_audit::{build_app_state, build_router};
use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use serde_json::{json, Value};
use tower::ServiceExt;

fn event(id: &str, run: &str) -> Value {
    json!({"event_id": id, "event_type": "ai_discovery_reported", "ts_utc": "2026-12-25T10:00:00Z", "actor": "tester",
        "system": "snapshot-pg", "run_id": run, "payload": {"ai_system_id": "sys-1", "model": "m"}})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn snapshots_stay_consistent_under_concurrent_appends() {
    let url = common::fresh_database_url().await.expect("AIGOV_TEST_PG_ADMIN_URL");
    let dir = tempfile::TempDir::new().unwrap();
    std::env::set_var("AIGOV_ENVIRONMENT", "dev");
    std::env::set_var("AIGOV_LEDGER_BACKEND", "postgres");
    std::env::set_var("AIGOV_DB_DURABILITY", "single_node");
    std::env::set_var("AIGOV_AUTO_MIGRATE", "true");
    std::env::set_var("AIGOV_LEDGER_DIR", dir.path());
    std::env::set_var("AIGOV_DATABASE_URL", &url);
    std::env::set_var("AIGOV_API_KEYS", "snap-key");
    std::env::set_var("AIGOV_API_KEYS_JSON", json!({"snap-key": "snap-tenant"}).to_string());
    let app = build_router(build_app_state().await.expect("core state"));
    let pool = aigov_audit::db::init_pool_from_env().await.expect("pool");

    const WRITES: usize = 60;
    let writer_app = app.clone();
    let writer = tokio::spawn(async move {
        for i in 0..WRITES {
            let run = if i % 2 == 0 { "snap-run-p" } else { "snap-run-q" };
            let req = Request::builder()
                .method("POST")
                .uri("/evidence")
                .header(header::AUTHORIZATION, "Bearer snap-key")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(event(&format!("snap-ev-{i}"), run).to_string()))
                .unwrap();
            let st = writer_app.clone().oneshot(req).await.unwrap().status();
            assert_eq!(st, StatusCode::OK, "append {i}");
        }
    });

    let mut snapshots = 0usize;
    let mut last_seen = 0usize;
    while !writer.is_finished() || snapshots < 50 {
        let snap = aigov_audit::pg_ledger::run_snapshot(&pool, "snap-tenant", "snap-run-p")
            .await
            .expect("every snapshot is consistent: a refusal here would be an inconsistency");
        // The head is never older than the records of the snapshot.
        for r in &snap.records {
            assert!(r.seq <= snap.head_seq, "a record newer than the head: seq {} head {}", r.seq, snap.head_seq);
        }
        // Records are in sequence order, and each record's hash is the hash of its link and its event.
        for w in snap.records.windows(2) {
            assert!(w[0].seq < w[1].seq, "records out of order");
        }
        for r in &snap.records {
            assert_eq!(
                aigov_audit::pg_ledger::record_hash(&r.prev_hash, &r.event_json),
                r.record_hash,
                "a record's hash does not match its link and event at seq {}",
                r.seq
            );
        }
        // Snapshots only move forward: a later snapshot never has fewer of the run's records.
        assert!(snap.records.len() >= last_seen, "a later snapshot lost records");
        last_seen = snap.records.len();
        snapshots += 1;
        if snapshots > 5000 {
            break;
        }
    }
    writer.await.unwrap();

    // The final state: every write is present, the run's records are complete, and the head is the last write.
    let fin = aigov_audit::pg_ledger::run_snapshot(&pool, "snap-tenant", "snap-run-p").await.unwrap();
    assert_eq!(fin.records.len(), WRITES / 2, "every run-p write is in the final snapshot");
    assert_eq!(fin.head_seq as usize, WRITES, "the head is the last of all writes");
    assert!(snapshots >= 50, "the reader took a meaningful number of snapshots during the writes: {snapshots}");
}
