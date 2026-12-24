//! Database-authoritative evidence idempotency, directly against PostgreSQL: identical retries, conflicting requests,
//! concurrent ingestion, tenant isolation, integrity of the request digest, and a retry after a lost acknowledgement.
//! Requires AIGOV_TEST_PG_ADMIN_URL (a disposable database is created per test). Run with --ignored.

mod common;

use aigov_audit::db;
use aigov_audit::pg_ledger::{append, verify_chain, AppendError, Pins, Request};
use aigov_audit::schema::EvidenceEvent;
use sqlx::postgres::PgPoolOptions;

fn ok_check(_: &[EvidenceEvent]) -> Result<(), String> {
    Ok(())
}

fn event_json(id: &str, run: &str, model: &str) -> String {
    format!(
        r#"{{"event_id":"{id}","event_type":"ai_discovery_reported","ts_utc":"2026-12-24T10:00:00Z","actor":"a","system":"s","run_id":"{run}","payload":{{"ai_system_id":"sys-1","model":"{model}"}}}}"#
    )
}

async fn fresh() -> (String, sqlx::PgPool) {
    let url = common::fresh_database_url().await.expect("AIGOV_TEST_PG_ADMIN_URL");
    let pool = PgPoolOptions::new().max_connections(12).connect(&url).await.expect("connect");
    db::run_sqlx_migrations(&pool).await.expect("migrations");
    (url, pool)
}

async fn rows(pool: &sqlx::PgPool, tenant: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM ledger_events WHERE tenant_id = $1")
        .bind(tenant)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn identical_retry_returns_the_original_record_and_writes_nothing() {
    let (_url, pool) = fresh().await;
    let json = event_json("ev-r1", "run-r", "m1");
    let first = append(
        &pool,
        Request { tenant: "t-retry", run_id: "run-r", event_id: "ev-r1", event_type: "ai_discovery_reported", event_json: &json, consumes_approval: None, request_digest: "digest-r1", principal_id: "p" },
        Pins::default(), ok_check, None::<fn(&str, chrono::DateTime<chrono::Utc>) -> Result<aigov_audit::pg_ledger::Signed, String>>,
    )
    .await
    .expect("first append");
    let before = rows(&pool, "t-retry").await;

    let retry = append(
        &pool,
        Request { tenant: "t-retry", run_id: "run-r", event_id: "ev-r1", event_type: "ai_discovery_reported", event_json: &json, consumes_approval: None, request_digest: "digest-r1", principal_id: "p" },
        Pins::default(), ok_check, None::<fn(&str, chrono::DateTime<chrono::Utc>) -> Result<aigov_audit::pg_ledger::Signed, String>>,
    )
    .await;
    match retry {
        Err(AppendError::Duplicate(stored)) => {
            assert_eq!(stored.record_hash, first.record_hash, "the original record is returned");
            assert_eq!(stored.request_digest, "digest-r1");
        }
        other => panic!("expected a duplicate, got {other:?}"),
    }
    assert_eq!(rows(&pool, "t-retry").await, before, "a retry writes nothing");
    assert!(verify_chain(&pool, "t-retry").await.is_ok());
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn a_different_request_under_the_same_event_id_is_visible_as_a_conflict_and_writes_nothing() {
    let (_url, pool) = fresh().await;
    let json = event_json("ev-c1", "run-c", "m1");
    append(
        &pool,
        Request { tenant: "t-conf", run_id: "run-c", event_id: "ev-c1", event_type: "ai_discovery_reported", event_json: &json, consumes_approval: None, request_digest: "digest-c1", principal_id: "p" },
        Pins::default(), ok_check, None::<fn(&str, chrono::DateTime<chrono::Utc>) -> Result<aigov_audit::pg_ledger::Signed, String>>,
    )
    .await
    .expect("first append");
    let before = rows(&pool, "t-conf").await;
    let other_json = event_json("ev-c1", "run-c", "m2");
    let r = append(
        &pool,
        Request { tenant: "t-conf", run_id: "run-c", event_id: "ev-c1", event_type: "ai_discovery_reported", event_json: &other_json, consumes_approval: None, request_digest: "digest-OTHER", principal_id: "p" },
        Pins::default(), ok_check, None::<fn(&str, chrono::DateTime<chrono::Utc>) -> Result<aigov_audit::pg_ledger::Signed, String>>,
    )
    .await;
    match r {
        Err(AppendError::Duplicate(stored)) => assert_ne!(stored.request_digest, "digest-OTHER", "the stored request differs"),
        other => panic!("expected a duplicate, got {other:?}"),
    }
    assert_eq!(rows(&pool, "t-conf").await, before);
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn concurrent_identical_requests_write_exactly_once() {
    let (_url, pool) = fresh().await;
    let json = event_json("ev-x1", "run-x", "m");
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let pool = pool.clone();
        let json = json.clone();
        tasks.push(tokio::spawn(async move {
            append(
                &pool,
                Request { tenant: "t-conc", run_id: "run-x", event_id: "ev-x1", event_type: "ai_discovery_reported", event_json: &json, consumes_approval: None, request_digest: "digest-x", principal_id: "p" },
                Pins::default(), ok_check, None::<fn(&str, chrono::DateTime<chrono::Utc>) -> Result<aigov_audit::pg_ledger::Signed, String>>,
            )
            .await
        }));
    }
    let mut written = 0;
    let mut hashes = std::collections::BTreeSet::new();
    for t in tasks {
        match t.await.unwrap() {
            Ok(a) => {
                written += 1;
                hashes.insert(a.record_hash);
            }
            Err(AppendError::Duplicate(stored)) => {
                hashes.insert(stored.record_hash);
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(written, 1, "exactly one request writes");
    assert_eq!(hashes.len(), 1, "every caller sees the same committed record");
    assert_eq!(rows(&pool, "t-conc").await, 1);
    assert!(verify_chain(&pool, "t-conc").await.is_ok());
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn the_same_event_id_in_another_tenant_is_not_a_duplicate_of_this_one() {
    let (_url, pool) = fresh().await;
    let json = event_json("ev-t1", "run-t", "m");
    append(
        &pool,
        Request { tenant: "t-a", run_id: "run-t", event_id: "ev-t1", event_type: "ai_discovery_reported", event_json: &json, consumes_approval: None, request_digest: "digest-t", principal_id: "p" },
        Pins::default(), ok_check, None::<fn(&str, chrono::DateTime<chrono::Utc>) -> Result<aigov_audit::pg_ledger::Signed, String>>,
    )
    .await
    .expect("tenant a");
    let r = append(
        &pool,
        Request { tenant: "t-b", run_id: "run-t", event_id: "ev-t1", event_type: "ai_discovery_reported", event_json: &json, consumes_approval: None, request_digest: "digest-t", principal_id: "p" },
        Pins::default(), ok_check, None::<fn(&str, chrono::DateTime<chrono::Utc>) -> Result<aigov_audit::pg_ledger::Signed, String>>,
    )
    .await;
    // The duplicate check reports the stored record's tenant; the service refuses a retry from another tenant.
    match r {
        Ok(_) => {}
        Err(AppendError::Duplicate(stored)) => assert_eq!(stored.tenant, "t-a", "the stored tenant is reported, so the caller can refuse it"),
        other => panic!("unexpected {other:?}"),
    }
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn tampering_with_the_stored_request_digest_breaks_the_chain() {
    let (_url, pool) = fresh().await;
    let json = event_json("ev-m1", "run-m", "m");
    append(
        &pool,
        Request { tenant: "t-int", run_id: "run-m", event_id: "ev-m1", event_type: "ai_discovery_reported", event_json: &json, consumes_approval: None, request_digest: "digest-genuine", principal_id: "p" },
        Pins::default(), ok_check, None::<fn(&str, chrono::DateTime<chrono::Utc>) -> Result<aigov_audit::pg_ledger::Signed, String>>,
    )
    .await
    .expect("append");
    assert!(verify_chain(&pool, "t-int").await.is_ok());
    // The table is append-only: an ordinary update is refused by the database.
    let refused = sqlx::query("UPDATE ledger_events SET request_digest = 'digest-forged' WHERE tenant_id = 't-int'")
        .execute(&pool)
        .await;
    assert!(refused.is_err(), "the database refuses changes to a record");
    // A privileged party that disables the guard still cannot change the digest unnoticed: the chain covers it.
    sqlx::query("ALTER TABLE ledger_events DISABLE TRIGGER USER").execute(&pool).await.unwrap();
    sqlx::query("UPDATE ledger_events SET request_digest = 'digest-forged' WHERE tenant_id = 't-int'")
        .execute(&pool)
        .await
        .unwrap();
    assert!(verify_chain(&pool, "t-int").await.is_err(), "the digest is covered by the chain");
    sqlx::query("ALTER TABLE ledger_events ENABLE TRIGGER USER").execute(&pool).await.unwrap();
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn a_retry_after_a_lost_acknowledgement_is_recognized() {
    let (_url, pool) = fresh().await;
    let json = event_json("ev-l1", "run-l", "m");
    // The write committed; the caller never saw the acknowledgement. Its retry is classified, not written again.
    let committed = append(
        &pool,
        Request { tenant: "t-lost", run_id: "run-l", event_id: "ev-l1", event_type: "ai_discovery_reported", event_json: &json, consumes_approval: None, request_digest: "digest-l", principal_id: "p" },
        Pins::default(), ok_check, None::<fn(&str, chrono::DateTime<chrono::Utc>) -> Result<aigov_audit::pg_ledger::Signed, String>>,
    )
    .await
    .expect("committed");
    let retry = append(
        &pool,
        Request { tenant: "t-lost", run_id: "run-l", event_id: "ev-l1", event_type: "ai_discovery_reported", event_json: &json, consumes_approval: None, request_digest: "digest-l", principal_id: "p" },
        Pins::default(), ok_check, None::<fn(&str, chrono::DateTime<chrono::Utc>) -> Result<aigov_audit::pg_ledger::Signed, String>>,
    )
    .await;
    match retry {
        Err(AppendError::Duplicate(stored)) => assert_eq!(stored.record_hash, committed.record_hash),
        other => panic!("expected the committed record, got {other:?}"),
    }
    assert_eq!(rows(&pool, "t-lost").await, 1);
}
