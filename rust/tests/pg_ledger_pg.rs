//! Database-authoritative ledger: concurrency, single use, idempotent retry, and failure at the transaction boundaries.
//! Each "host" is a separate connection pool to one database, as independent Core instances would be.
//! Requires AIGOV_TEST_PG_ADMIN_URL (a disposable database is created per test). Run with --ignored.

mod common;

use aigov_audit::db;
use aigov_audit::pg_ledger::{append, verify_chain, AppendError, Pins, Request};
use aigov_audit::schema::EvidenceEvent;

fn ok_check(_: &[EvidenceEvent]) -> Result<(), String> {
    Ok(())
}
use chrono::{DateTime, Utc};
use sqlx::postgres::PgPoolOptions;

type NoSign = fn(&str, DateTime<Utc>) -> Result<String, String>;
fn no_sign() -> Option<NoSign> {
    None
}

async fn hosts(url: &str, n: usize) -> Vec<sqlx::PgPool> {
    let mut out = Vec::new();
    for _ in 0..n {
        out.push(
            PgPoolOptions::new()
                .max_connections(3)
                .acquire_timeout(std::time::Duration::from_secs(10))
                .connect(url)
                .await
                .expect("connect host"),
        );
    }
    out
}

async fn fresh() -> (String, sqlx::PgPool) {
    let url = common::fresh_database_url().await.expect("AIGOV_TEST_PG_ADMIN_URL");
    let pool = PgPoolOptions::new().max_connections(3).connect(&url).await.expect("connect");
    db::run_sqlx_migrations(&pool).await.expect("migrations");
    (url, pool)
}

/// A complete evidence event, as the service stores it (the run reader parses every record as an event).
fn event_json(id: &str) -> String {
    format!(
        r#"{{"event_id":"{id}","event_type":"ai_discovery_reported","ts_utc":"2026-11-29T10:00:00Z","actor":"a","system":"s","run_id":"r","payload":{{}}}}"#
    )
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn four_hosts_append_one_chain_without_loss() {
    let (url, _) = fresh().await;
    let pools = hosts(&url, 4).await;
    let mut tasks = Vec::new();
    for (h, pool) in pools.into_iter().enumerate() {
        tasks.push(tokio::spawn(async move {
            let mut ok = 0;
            for i in 0..25 {
                let id = format!("h{h}-e{i}");
                let json = event_json(&id);
                let r = append(&pool, Request { tenant: "t1", run_id: "r", event_id: &id, event_type: "ai_discovery_reported", event_json: &json, consumes_approval: None }, Pins::default(), ok_check, no_sign()).await;
                assert!(r.is_ok(), "append {id} failed: {r:?}");
                ok += 1;
            }
            ok
        }));
    }
    let mut total = 0;
    for t in tasks {
        total += t.await.unwrap();
    }
    assert_eq!(total, 100);
    let check = hosts(&url, 1).await.pop().unwrap();
    assert_eq!(verify_chain(&check, "t1").await.unwrap(), 100);
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn duplicate_event_id_is_recorded_once_across_hosts() {
    let (url, _) = fresh().await;
    let pools = hosts(&url, 4).await;
    let mut tasks = Vec::new();
    for pool in pools.into_iter().cycle().take(8) {
        tasks.push(tokio::spawn(async move {
            let json = event_json("same-id");
            append(&pool, Request { tenant: "t1", run_id: "r", event_id: "same-id", event_type: "ai_discovery_reported", event_json: &json, consumes_approval: None }, Pins::default(), ok_check, no_sign()).await
        }));
    }
    let mut ok = 0;
    let mut dup = 0;
    for t in tasks {
        match t.await.unwrap() {
            Ok(_) => ok += 1,
            Err(AppendError::Duplicate { .. }) => dup += 1,
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!((ok, dup), (1, 7));
    let check = hosts(&url, 1).await.pop().unwrap();
    assert_eq!(verify_chain(&check, "t1").await.unwrap(), 1);
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn one_approval_authorizes_once_across_four_hosts() {
    let (url, _) = fresh().await;
    let pools = hosts(&url, 4).await;
    let appr = event_json("appr-1");
    let approval = append(&pools[0], Request { tenant: "t1", run_id: "r", event_id: "appr-1", event_type: "human_approved", event_json: &appr, consumes_approval: None }, Pins::default(), ok_check, no_sign()).await;
    assert!(approval.is_ok());

    let mut tasks = Vec::new();
    for (h, pool) in pools.into_iter().enumerate() {
        for i in 0..4 {
            let pool = pool.clone();
            tasks.push(tokio::spawn(async move {
                let id = format!("call-{h}-{i}");
                let json = event_json(&id);
                let sign = Some(|hash: &str, _t: DateTime<Utc>| Ok::<String, String>(format!("auth-{}", &hash[..8])));
                append(&pool, Request { tenant: "t1", run_id: "r", event_id: &id, event_type: "consequential_tool_call", event_json: &json, consumes_approval: Some("appr-1") }, Pins::default(), ok_check, sign).await
            }));
        }
    }
    let mut authorized = 0;
    let mut consumed = 0;
    for t in tasks {
        match t.await.unwrap() {
            Ok(a) => {
                assert!(a.authorization_json.is_some());
                authorized += 1
            }
            Err(AppendError::ApprovalConsumed) => consumed += 1,
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!((authorized, consumed), (1, 15), "one authorization, fifteen refused");
    let check = hosts(&url, 1).await.pop().unwrap();
    let (n,): (i64,) = sqlx::query_as("SELECT count(*) FROM approval_consumptions WHERE tenant_id='t1' AND approval_event_id='appr-1'")
        .fetch_one(&check).await.unwrap();
    assert_eq!(n, 1);
    assert_eq!(verify_chain(&check, "t1").await.unwrap(), 2);
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn a_retry_after_a_lost_response_returns_the_stored_authorization() {
    let (url, pool) = fresh().await;
    let appr = event_json("appr-2");
    append(&pool, Request { tenant: "t1", run_id: "r", event_id: "appr-2", event_type: "human_approved", event_json: &appr, consumes_approval: None }, Pins::default(), ok_check, no_sign()).await.unwrap();
    let json = event_json("call-x");
    let first = append(&pool, Request { tenant: "t1", run_id: "r", event_id: "call-x", event_type: "consequential_tool_call", event_json: &json, consumes_approval: Some("appr-2") },Pins::default(), ok_check,
        Some(|h: &str, _t: DateTime<Utc>| Ok::<String, String>(format!("auth-{}", &h[..8])))).await.unwrap();
    // The response was lost; the client retries with the same event id and a different signer. The stored answer is returned.
    let retry = append(&pool, Request { tenant: "t1", run_id: "r", event_id: "call-x", event_type: "consequential_tool_call", event_json: &json, consumes_approval: Some("appr-2") },Pins::default(), ok_check,
        Some(|_h: &str, _t: DateTime<Utc>| Ok::<String, String>("DIFFERENT".to_string()))).await;
    assert_eq!(retry, Err(AppendError::Duplicate { authorization_json: first.authorization_json.clone() }));
    let (n,): (i64,) = sqlx::query_as("SELECT count(*) FROM approval_consumptions WHERE approval_event_id='appr-2'").fetch_one(&pool).await.unwrap();
    assert_eq!(n, 1);
    drop(url);
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn a_signing_refusal_records_nothing_and_consumes_nothing() {
    let (_url, pool) = fresh().await;
    let appr = event_json("appr-3");
    append(&pool, Request { tenant: "t1", run_id: "r", event_id: "appr-3", event_type: "human_approved", event_json: &appr, consumes_approval: None }, Pins::default(), ok_check, no_sign()).await.unwrap();
    let json = event_json("call-refused");
    let refused = append(&pool, Request { tenant: "t1", run_id: "r", event_id: "call-refused", event_type: "consequential_tool_call", event_json: &json, consumes_approval: Some("appr-3") },Pins::default(), ok_check,
        Some(|_h: &str, _t: DateTime<Utc>| Err::<String, String>("key retired".to_string()))).await;
    assert!(matches!(refused, Err(AppendError::Store(ref m)) if m.contains("signing refused")), "{refused:?}");
    assert_eq!(verify_chain(&pool, "t1").await.unwrap(), 1, "the refused event is not in the chain");
    let (n,): (i64,) = sqlx::query_as("SELECT count(*) FROM approval_consumptions WHERE approval_event_id='appr-3'").fetch_one(&pool).await.unwrap();
    assert_eq!(n, 0, "the approval is not consumed by a refused call");
    // The approval remains usable.
    let ok = append(&pool, Request { tenant: "t1", run_id: "r", event_id: "call-later", event_type: "consequential_tool_call", event_json: &event_json("call-later"), consumes_approval: Some("appr-3") },Pins::default(), ok_check,
        Some(|h: &str, _t: DateTime<Utc>| Ok::<String, String>(format!("auth-{}", &h[..8])))).await;
    assert!(ok.is_ok(), "{ok:?}");
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn an_uncommitted_transaction_leaves_nothing_behind() {
    let (_url, pool) = fresh().await;
    {
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("INSERT INTO ledger_heads (tenant_id, seq, head_hash) VALUES ('t9', 0, 'GENESIS')").execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO ledger_events (tenant_id, seq, event_id, prev_hash, record_hash, event_json, event_type) VALUES ('t9', 1, 'lost', 'GENESIS', repeat('a', 64), '{}', 'x')")
            .execute(&mut *tx).await.unwrap();
        // The process ends here, before commit. Dropping the transaction rolls it back.
    }
    let (n,): (i64,) = sqlx::query_as("SELECT count(*) FROM ledger_events WHERE tenant_id='t9'").fetch_one(&pool).await.unwrap();
    let (h,): (i64,) = sqlx::query_as("SELECT count(*) FROM ledger_heads WHERE tenant_id='t9'").fetch_one(&pool).await.unwrap();
    assert_eq!((n, h), (0, 0));
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn an_approval_that_is_not_recorded_is_refused() {
    let (_url, pool) = fresh().await;
    let json = event_json("call-noappr");
    let r = append(&pool, Request { tenant: "t1", run_id: "r", event_id: "call-noappr", event_type: "consequential_tool_call", event_json: &json, consumes_approval: Some("never-recorded") },Pins::default(), ok_check,
        Some(|h: &str, _t: DateTime<Utc>| Ok::<String, String>(format!("auth-{}", &h[..8])))).await;
    assert_eq!(r, Err(AppendError::ApprovalNotFound));
    assert_eq!(verify_chain(&pool, "t1").await.unwrap_or(0), 0);
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn an_unreachable_database_refuses_without_partial_state() {
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(std::time::Duration::from_secs(2))
        .connect_lazy("postgresql://nobody:nothing@127.0.0.1:1/none")
        .unwrap();
    let json = event_json("unreachable");
    let r = append(&pool, Request { tenant: "t1", run_id: "r", event_id: "unreachable", event_type: "ai_discovery_reported", event_json: &json, consumes_approval: None }, Pins::default(), ok_check, no_sign()).await;
    assert!(matches!(r, Err(AppendError::Store(_))), "{r:?}");
}

/// Negative control: the check-then-act pattern that the design rules out. The check and the write are separate statements, and
/// the table has no unique key. Concurrent hosts can all pass the check before any of them writes.
#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn negative_control_check_then_act_consumes_an_approval_more_than_once() {
    let url = common::fresh_database_url().await.expect("AIGOV_TEST_PG_ADMIN_URL");
    let pools = hosts(&url, 8).await;
    sqlx::query("CREATE TABLE naive_consumptions (approval text NOT NULL, call_id text NOT NULL)")
        .execute(&pools[0]).await.unwrap();
    let mut tasks = Vec::new();
    for (i, pool) in pools.into_iter().enumerate() {
        tasks.push(tokio::spawn(async move {
            // Every host checks first, then writes. The check and the write are not one atomic step.
            let (seen,): (i64,) = sqlx::query_as("SELECT count(*) FROM naive_consumptions WHERE approval = 'appr'")
                .fetch_one(&pool).await.unwrap();
            if seen == 0 {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                sqlx::query("INSERT INTO naive_consumptions (approval, call_id) VALUES ('appr', $1)")
                    .bind(format!("call-{i}")).execute(&pool).await.unwrap();
                return true;
            }
            false
        }));
    }
    let mut authorized = 0;
    for t in tasks {
        if t.await.unwrap() {
            authorized += 1;
        }
    }
    // The control shows the race: more than one host authorizes the same approval. This is why the design uses a unique key
    // written in the same transaction as the check (see `append`), and never a check followed by a write.
    assert!(authorized > 1, "the naive pattern did not race in this run ({authorized}); the control is inconclusive");
}
