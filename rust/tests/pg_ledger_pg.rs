//! Database-authoritative ledger: concurrency, single use, idempotent retry, and failure at the transaction boundaries.
//! Each "host" is a separate connection pool to one database, as independent Core instances would be.
//! Requires AIGOV_TEST_PG_ADMIN_URL (a disposable database is created per test). Run with --ignored.

mod common;

use aigov_audit::db;
use aigov_audit::pg_ledger::{
    append, append_anchored, verify_chain, Anchors, AppendError, Request,
};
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
    let url = common::fresh_database_url()
        .await
        .expect("AIGOV_TEST_PG_ADMIN_URL");
    let pool = PgPoolOptions::new()
        .max_connections(3)
        .connect(&url)
        .await
        .expect("connect");
    db::run_sqlx_migrations(&pool).await.expect("migrations");
    (url, pool)
}

fn event_json(id: &str) -> String {
    event_json_for(id, "ai_discovery_reported")
}

fn event_json_for(id: &str, event_type: &str) -> String {
    format!(r#"{{"event_id":"{id}","event_type":"{event_type}","run":"r"}}"#)
}

async fn insert_anchors(
    pool: &sqlx::PgPool,
    policy_revision: i64,
    policy_digest: &str,
    registry_seq: i64,
    registry_head: &str,
) {
    sqlx::query("INSERT INTO policy_revision_anchor (policy_id, revision, digest_sha256) VALUES ('policy-1', $1, $2)")
        .bind(policy_revision)
        .bind(policy_digest)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO key_registry_anchor (registry_id, seq, head_hash) VALUES ('registry-1', $1, $2)")
        .bind(registry_seq)
        .bind(registry_head)
        .execute(pool)
        .await
        .unwrap();
}

fn anchors<'a>(
    policy_revision: i64,
    policy_digest: &'a str,
    registry_seq: i64,
    registry_head: &'a str,
) -> Anchors<'a> {
    Anchors {
        policy_id: "policy-1",
        policy_revision,
        policy_digest,
        registry_id: "registry-1",
        registry_seq,
        registry_head_hash: registry_head,
    }
}

async fn attempt_anchored(
    pool: &sqlx::PgPool,
    snapshot: Anchors<'_>,
) -> Result<aigov_audit::pg_ledger::Appended, AppendError> {
    let json = event_json("anchored-call");
    append_anchored(
        pool,
        Request {
            tenant: "t1",
            event_id: "anchored-call",
            event_type: "ai_discovery_reported",
            event_json: &json,
            consumes_approval: None,
        },
        snapshot,
        |_| Ok(()),
        no_sign(),
    )
    .await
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
                let r = append(
                    &pool,
                    Request {
                        tenant: "t1",
                        event_id: &id,
                        event_type: "ai_discovery_reported",
                        event_json: &json,
                        consumes_approval: None,
                    },
                    no_sign(),
                )
                .await;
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
            append(
                &pool,
                Request {
                    tenant: "t1",
                    event_id: "same-id",
                    event_type: "ai_discovery_reported",
                    event_json: &json,
                    consumes_approval: None,
                },
                no_sign(),
            )
            .await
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
    let appr = event_json_for("appr-1", "human_approved");
    let approval = append(
        &pools[0],
        Request {
            tenant: "t1",
            event_id: "appr-1",
            event_type: "human_approved",
            event_json: &appr,
            consumes_approval: None,
        },
        no_sign(),
    )
    .await;
    assert!(approval.is_ok());

    let mut tasks = Vec::new();
    for (h, pool) in pools.into_iter().enumerate() {
        for i in 0..4 {
            let pool = pool.clone();
            tasks.push(tokio::spawn(async move {
                let id = format!("call-{h}-{i}");
                let json = event_json_for(&id, "consequential_tool_call");
                let sign = Some(|hash: &str, _t: DateTime<Utc>| {
                    Ok::<String, String>(format!("auth-{}", &hash[..8]))
                });
                append(
                    &pool,
                    Request {
                        tenant: "t1",
                        event_id: &id,
                        event_type: "consequential_tool_call",
                        event_json: &json,
                        consumes_approval: Some("appr-1"),
                    },
                    sign,
                )
                .await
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
    assert_eq!(
        (authorized, consumed),
        (1, 15),
        "one authorization, fifteen refused"
    );
    let check = hosts(&url, 1).await.pop().unwrap();
    let (n,): (i64,) = sqlx::query_as("SELECT count(*) FROM approval_consumptions WHERE tenant_id='t1' AND approval_event_id='appr-1'")
        .fetch_one(&check).await.unwrap();
    assert_eq!(n, 1);
    assert_eq!(verify_chain(&check, "t1").await.unwrap(), 2);
}

/// This fixture is also rendered into the bounded TLA+ model constants by
/// scripts/render_approval_ledger_tlc.py. The same scenario therefore checks
/// concrete PostgreSQL outcomes and the model's safety invariants. It is not a
/// refinement proof between the model and the Rust implementation.
#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn shared_model_scenario_matches_postgres_approval_retry_contract() {
    let scenario: serde_json::Value =
        serde_json::from_str(include_str!("../../formal/approval-ledger-scenario.json"))
            .expect("shared formal scenario is valid JSON");
    let tenant = scenario["tenant"].as_str().unwrap();
    let approval_id = scenario["approval_event_id"].as_str().unwrap();
    let call_id = scenario["first_call_event_id"].as_str().unwrap();
    let retry_id = scenario["retry_event_id"].as_str().unwrap();
    let second_call_id = scenario["second_call_event_id"].as_str().unwrap();

    let (_url, pool) = fresh().await;
    let approval_json = event_json_for(approval_id, "human_approved");
    append(
        &pool,
        Request {
            tenant,
            event_id: approval_id,
            event_type: "human_approved",
            event_json: &approval_json,
            consumes_approval: None,
        },
        no_sign(),
    )
    .await
    .expect("approval is committed");

    let call_json = event_json_for(call_id, "consequential_tool_call");
    let sign = |hash: &str, _time: DateTime<Utc>| {
        Ok::<String, String>(format!("authorization-{}", &hash[..8]))
    };
    let first = append(
        &pool,
        Request {
            tenant,
            event_id: call_id,
            event_type: "consequential_tool_call",
            event_json: &call_json,
            consumes_approval: Some(approval_id),
        },
        Some(sign),
    )
    .await
    .expect("first call is authorized");
    assert_eq!(scenario["expected"]["first_call"], "authorized");

    let retry_json = event_json_for(retry_id, "consequential_tool_call");
    let retry = append(
        &pool,
        Request {
            tenant,
            event_id: retry_id,
            event_type: "consequential_tool_call",
            event_json: &retry_json,
            consumes_approval: Some(approval_id),
        },
        Some(|_hash: &str, _time: DateTime<Utc>| {
            Ok::<String, String>("must-not-replace-stored-authorization".to_string())
        }),
    )
    .await;
    assert_eq!(
        retry,
        Err(AppendError::Duplicate {
            authorization_json: first.authorization_json.clone()
        })
    );
    assert_eq!(
        scenario["expected"]["retry"],
        "duplicate_same_authorization"
    );

    let second_json = event_json_for(second_call_id, "consequential_tool_call");
    let second = append(
        &pool,
        Request {
            tenant,
            event_id: second_call_id,
            event_type: "consequential_tool_call",
            event_json: &second_json,
            consumes_approval: Some(approval_id),
        },
        Some(|hash: &str, _time: DateTime<Utc>| {
            Ok::<String, String>(format!("authorization-{}", &hash[..8]))
        }),
    )
    .await;
    assert_eq!(second, Err(AppendError::ApprovalConsumed));
    assert_eq!(scenario["expected"]["second_call"], "approval_consumed");
    assert_eq!(verify_chain(&pool, tenant).await.unwrap(), 2);
    assert_eq!(scenario["expected"]["committed_events"], 2);
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn a_retry_after_a_lost_response_returns_the_stored_authorization() {
    let (url, pool) = fresh().await;
    let appr = event_json_for("appr-2", "human_approved");
    append(
        &pool,
        Request {
            tenant: "t1",
            event_id: "appr-2",
            event_type: "human_approved",
            event_json: &appr,
            consumes_approval: None,
        },
        no_sign(),
    )
    .await
    .unwrap();
    let json = event_json_for("call-x", "consequential_tool_call");
    let first = append(
        &pool,
        Request {
            tenant: "t1",
            event_id: "call-x",
            event_type: "consequential_tool_call",
            event_json: &json,
            consumes_approval: Some("appr-2"),
        },
        Some(|h: &str, _t: DateTime<Utc>| Ok::<String, String>(format!("auth-{}", &h[..8]))),
    )
    .await
    .unwrap();
    // The response was lost; the client retries with the same event id and a different signer. The stored answer is returned.
    let retry = append(
        &pool,
        Request {
            tenant: "t1",
            event_id: "call-x",
            event_type: "consequential_tool_call",
            event_json: &json,
            consumes_approval: Some("appr-2"),
        },
        Some(|_h: &str, _t: DateTime<Utc>| Ok::<String, String>("DIFFERENT".to_string())),
    )
    .await;
    assert_eq!(
        retry,
        Err(AppendError::Duplicate {
            authorization_json: first.authorization_json.clone()
        })
    );
    let (n,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM approval_consumptions WHERE approval_event_id='appr-2'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(n, 1);
    drop(url);
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn a_signing_refusal_records_nothing_and_consumes_nothing() {
    let (_url, pool) = fresh().await;
    let appr = event_json_for("appr-3", "human_approved");
    append(
        &pool,
        Request {
            tenant: "t1",
            event_id: "appr-3",
            event_type: "human_approved",
            event_json: &appr,
            consumes_approval: None,
        },
        no_sign(),
    )
    .await
    .unwrap();
    let json = event_json_for("call-refused", "consequential_tool_call");
    let refused = append(
        &pool,
        Request {
            tenant: "t1",
            event_id: "call-refused",
            event_type: "consequential_tool_call",
            event_json: &json,
            consumes_approval: Some("appr-3"),
        },
        Some(|_h: &str, _t: DateTime<Utc>| Err::<String, String>("key retired".to_string())),
    )
    .await;
    assert!(
        matches!(refused, Err(AppendError::Store(ref m)) if m.contains("signing refused")),
        "{refused:?}"
    );
    assert_eq!(
        verify_chain(&pool, "t1").await.unwrap(),
        1,
        "the refused event is not in the chain"
    );
    let (n,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM approval_consumptions WHERE approval_event_id='appr-3'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(n, 0, "the approval is not consumed by a refused call");
    // The approval remains usable.
    let ok = append(
        &pool,
        Request {
            tenant: "t1",
            event_id: "call-later",
            event_type: "consequential_tool_call",
            event_json: &event_json_for("call-later", "consequential_tool_call"),
            consumes_approval: Some("appr-3"),
        },
        Some(|h: &str, _t: DateTime<Utc>| Ok::<String, String>(format!("auth-{}", &h[..8]))),
    )
    .await;
    assert!(ok.is_ok(), "{ok:?}");
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn an_uncommitted_transaction_leaves_nothing_behind() {
    let (_url, pool) = fresh().await;
    {
        let mut tx = pool.begin().await.unwrap();
        sqlx::query(
            "INSERT INTO ledger_heads (tenant_id, seq, head_hash) VALUES ('t9', 0, 'GENESIS')",
        )
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query("INSERT INTO ledger_events (tenant_id, seq, event_id, prev_hash, record_hash, event_json, event_type) VALUES ('t9', 1, 'lost', 'GENESIS', repeat('a', 64), '{}', 'x')")
            .execute(&mut *tx).await.unwrap();
        // The process ends here, before commit. Dropping the transaction rolls it back.
    }
    let (n,): (i64,) = sqlx::query_as("SELECT count(*) FROM ledger_events WHERE tenant_id='t9'")
        .fetch_one(&pool)
        .await
        .unwrap();
    let (h,): (i64,) = sqlx::query_as("SELECT count(*) FROM ledger_heads WHERE tenant_id='t9'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!((n, h), (0, 0));
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn an_approval_that_is_not_recorded_is_refused() {
    let (_url, pool) = fresh().await;
    let json = event_json_for("call-noappr", "consequential_tool_call");
    let r = append(
        &pool,
        Request {
            tenant: "t1",
            event_id: "call-noappr",
            event_type: "consequential_tool_call",
            event_json: &json,
            consumes_approval: Some("never-recorded"),
        },
        Some(|h: &str, _t: DateTime<Utc>| Ok::<String, String>(format!("auth-{}", &h[..8]))),
    )
    .await;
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
    let r = append(
        &pool,
        Request {
            tenant: "t1",
            event_id: "unreachable",
            event_type: "ai_discovery_reported",
            event_json: &json,
            consumes_approval: None,
        },
        no_sign(),
    )
    .await;
    assert!(matches!(r, Err(AppendError::Store(_))), "{r:?}");
}

/// Negative control: the check-then-act pattern that the design rules out. The check and the write are separate statements, and
/// the table has no unique key. Concurrent hosts can all pass the check before any of them writes.
#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn negative_control_check_then_act_consumes_an_approval_more_than_once() {
    let url = common::fresh_database_url()
        .await
        .expect("AIGOV_TEST_PG_ADMIN_URL");
    let pools = hosts(&url, 8).await;
    sqlx::query("CREATE TABLE naive_consumptions (approval text NOT NULL, call_id text NOT NULL)")
        .execute(&pools[0])
        .await
        .unwrap();
    let mut tasks = Vec::new();
    for (i, pool) in pools.into_iter().enumerate() {
        tasks.push(tokio::spawn(async move {
            // Every host checks first, then writes. The check and the write are not one atomic step.
            let (seen,): (i64,) =
                sqlx::query_as("SELECT count(*) FROM naive_consumptions WHERE approval = 'appr'")
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            if seen == 0 {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                sqlx::query(
                    "INSERT INTO naive_consumptions (approval, call_id) VALUES ('appr', $1)",
                )
                .bind(format!("call-{i}"))
                .execute(&pool)
                .await
                .unwrap();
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
    assert!(
        authorized > 1,
        "the naive pattern did not race in this run ({authorized}); the control is inconclusive"
    );
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn superseded_policy_revision_refuses_without_writes() {
    let (_url, pool) = fresh().await;
    insert_anchors(&pool, 8, &"a".repeat(64), 3, "registry-head-3").await;
    assert_eq!(
        attempt_anchored(&pool, anchors(7, &"b".repeat(64), 3, "registry-head-3")).await,
        Err(AppendError::PolicySuperseded)
    );
    assert_eq!(verify_chain(&pool, "t1").await.unwrap(), 0);
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn policy_digest_mismatch_at_same_revision_refuses_without_writes() {
    let (_url, pool) = fresh().await;
    insert_anchors(&pool, 8, &"a".repeat(64), 3, "registry-head-3").await;
    assert_eq!(
        attempt_anchored(&pool, anchors(8, &"b".repeat(64), 3, "registry-head-3")).await,
        Err(AppendError::PolicyDigestMismatch)
    );
    assert_eq!(verify_chain(&pool, "t1").await.unwrap(), 0);
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn database_policy_anchor_behind_caller_snapshot_refuses_without_writes() {
    let (_url, pool) = fresh().await;
    insert_anchors(&pool, 7, &"a".repeat(64), 3, "registry-head-3").await;
    assert_eq!(
        attempt_anchored(&pool, anchors(8, &"a".repeat(64), 3, "registry-head-3")).await,
        Err(AppendError::PolicyAnchorBehind)
    );
    assert_eq!(verify_chain(&pool, "t1").await.unwrap(), 0);
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn host_behind_registry_anchor_refuses_without_writes() {
    let (_url, pool) = fresh().await;
    insert_anchors(&pool, 8, &"a".repeat(64), 9, "registry-head-9").await;
    assert_eq!(
        attempt_anchored(&pool, anchors(8, &"a".repeat(64), 8, "registry-head-8")).await,
        Err(AppendError::RegistryStale)
    );
    assert_eq!(verify_chain(&pool, "t1").await.unwrap(), 0);
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn substituted_registry_head_at_same_sequence_refuses_without_writes() {
    let (_url, pool) = fresh().await;
    insert_anchors(&pool, 8, &"a".repeat(64), 9, "registry-head-9").await;
    assert_eq!(
        attempt_anchored(&pool, anchors(8, &"a".repeat(64), 9, "substituted-head")).await,
        Err(AppendError::RegistryHeadMismatch)
    );
    assert_eq!(verify_chain(&pool, "t1").await.unwrap(), 0);
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn missing_registry_anchor_refuses_without_writes() {
    let (_url, pool) = fresh().await;
    sqlx::query("INSERT INTO policy_revision_anchor (policy_id, revision, digest_sha256) VALUES ('policy-1', 8, $1)")
        .bind("a".repeat(64))
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        attempt_anchored(&pool, anchors(8, &"a".repeat(64), 0, "GENESIS")).await,
        Err(AppendError::RegistryAnchorMissing)
    );
    assert_eq!(verify_chain(&pool, "t1").await.unwrap(), 0);
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn policy_refusal_keeps_the_ledger_unchanged() {
    let (_url, pool) = fresh().await;
    insert_anchors(&pool, 8, &"a".repeat(64), 3, "registry-head-3").await;
    let json = event_json("policy-denied");
    let result = append_anchored(
        &pool,
        Request {
            tenant: "t1",
            event_id: "policy-denied",
            event_type: "ai_discovery_reported",
            event_json: &json,
            consumes_approval: None,
        },
        anchors(8, &"a".repeat(64), 3, "registry-head-3"),
        |_| Err("policy_check_rejected".to_string()),
        no_sign(),
    )
    .await;
    assert_eq!(
        result,
        Err(AppendError::PolicyRefused(
            "policy_check_rejected".to_string()
        ))
    );
    assert_eq!(verify_chain(&pool, "t1").await.unwrap(), 0);
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn conflicting_event_id_replay_refuses_changed_evidence() {
    let (_url, pool) = fresh().await;
    let original = event_json("same-id");
    append(
        &pool,
        Request {
            tenant: "t1",
            event_id: "same-id",
            event_type: "ai_discovery_reported",
            event_json: &original,
            consumes_approval: None,
        },
        no_sign(),
    )
    .await
    .unwrap();
    let changed = r#"{"event_id":"same-id","event_type":"ai_discovery_reported","run":"other"}"#;
    assert_eq!(
        append(
            &pool,
            Request {
                tenant: "t1",
                event_id: "same-id",
                event_type: "ai_discovery_reported",
                event_json: changed,
                consumes_approval: None,
            },
            no_sign(),
        )
        .await,
        Err(AppendError::EventIdConflict)
    );
    assert_eq!(verify_chain(&pool, "t1").await.unwrap(), 1);
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn cross_tenant_approval_is_not_consumed_or_authorized() {
    let (_url, pool) = fresh().await;
    let approval_json = r#"{"event_id":"approval","event_type":"human_approved"}"#;
    append(
        &pool,
        Request {
            tenant: "tenant-a",
            event_id: "approval",
            event_type: "human_approved",
            event_json: approval_json,
            consumes_approval: None,
        },
        no_sign(),
    )
    .await
    .unwrap();
    let call_json = r#"{"event_id":"call","event_type":"consequential_tool_call"}"#;
    let result = append(
        &pool,
        Request {
            tenant: "tenant-b",
            event_id: "call",
            event_type: "consequential_tool_call",
            event_json: call_json,
            consumes_approval: Some("approval"),
        },
        Some(|hash: &str, _: DateTime<Utc>| Ok::<String, String>(hash.to_string())),
    )
    .await;
    assert_eq!(result, Err(AppendError::ApprovalNotFound));
    assert_eq!(verify_chain(&pool, "tenant-a").await.unwrap(), 1);
    assert_eq!(verify_chain(&pool, "tenant-b").await.unwrap(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn policy_activation_waits_for_anchored_decision_to_commit() {
    use std::sync::mpsc;
    use std::sync::Arc;
    use tokio::sync::Notify;

    let (url, pool) = fresh().await;
    let second_host = PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .unwrap();
    insert_anchors(&pool, 8, &"a".repeat(64), 3, "registry-head-3").await;

    let in_policy_check = Arc::new(Notify::new());
    let signal = in_policy_check.clone();
    let (release_tx, release_rx) = mpsc::channel();
    let writer = pool.clone();
    let append_thread = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let json = event_json("anchor-lock-call");
            append_anchored(
                &writer,
                Request {
                    tenant: "t1",
                    event_id: "anchor-lock-call",
                    event_type: "ai_discovery_reported",
                    event_json: &json,
                    consumes_approval: None,
                },
                anchors(8, &"a".repeat(64), 3, "registry-head-3"),
                |_| {
                    signal.notify_one();
                    release_rx
                        .recv_timeout(std::time::Duration::from_secs(10))
                        .map_err(|error| error.to_string())?;
                    Ok(())
                },
                no_sign(),
            )
            .await
        })
    });

    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        in_policy_check.notified(),
    )
    .await
    .expect("anchored append reached policy evaluation");

    let mut update = second_host.begin().await.unwrap();
    // PostgreSQL UPDATE of non-key columns takes FOR NO KEY UPDATE row locks.
    let result = sqlx::query(
        "SELECT policy_id FROM policy_revision_anchor WHERE policy_id = 'policy-1' FOR NO KEY UPDATE NOWAIT",
    )
    .fetch_one(&mut *update)
    .await;
    let is_lock_conflict = result
        .as_ref()
        .err()
        .and_then(|error| error.as_database_error())
        .and_then(|error| error.code())
        .as_deref()
        == Some("55P03");

    let _ = release_tx.send(());
    update.rollback().await.unwrap();
    let append_result = tokio::task::spawn_blocking(move || {
        append_thread.join().expect("append thread must not panic")
    })
    .await
    .unwrap();
    assert!(
        is_lock_conflict,
        "policy activation must be blocked while an anchored decision holds its snapshot"
    );
    assert!(append_result.is_ok());
    let (revision,): (i64,) =
        sqlx::query_as("SELECT revision FROM policy_revision_anchor WHERE policy_id = 'policy-1'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(revision, 8);
    assert_eq!(verify_chain(&pool, "t1").await.unwrap(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn backend_termination_after_reservation_rolls_back_record_and_approval() {
    use std::sync::Arc;
    use tokio::sync::Notify;

    let (url, admin) = fresh().await;
    insert_anchors(&admin, 8, &"a".repeat(64), 3, "registry-head-3").await;
    let approval_json = event_json_for("kill-approval", "human_approved");
    append(
        &admin,
        Request {
            tenant: "t1",
            event_id: "kill-approval",
            event_type: "human_approved",
            event_json: &approval_json,
            consumes_approval: None,
        },
        no_sign(),
    )
    .await
    .unwrap();

    let writer = PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .unwrap();
    let (backend_pid,): (i32,) = sqlx::query_as("SELECT pg_backend_pid()")
        .fetch_one(&writer)
        .await
        .unwrap();
    let signing_started = Arc::new(Notify::new());
    let notify_signing = signing_started.clone();
    let append_task = tokio::spawn(async move {
        let event = event_json_for("kill-call", "consequential_tool_call");
        append_anchored(
            &writer,
            Request {
                tenant: "t1",
                event_id: "kill-call",
                event_type: "consequential_tool_call",
                event_json: &event,
                consumes_approval: Some("kill-approval"),
            },
            anchors(8, &"a".repeat(64), 3, "registry-head-3"),
            |_| Ok(()),
            Some(move |hash: &str, _now: DateTime<Utc>| {
                notify_signing.notify_one();
                std::thread::sleep(std::time::Duration::from_secs(2));
                Ok::<String, String>(format!("authorization-{hash}"))
            }),
        )
        .await
    });

    signing_started.notified().await;
    let (terminated,): (bool,) = sqlx::query_as("SELECT pg_terminate_backend($1)")
        .bind(backend_pid)
        .fetch_one(&admin)
        .await
        .unwrap();
    assert!(terminated, "the isolated test backend should terminate");
    assert!(matches!(
        append_task.await.unwrap(),
        Err(AppendError::Store(_))
    ));

    assert_eq!(verify_chain(&admin, "t1").await.unwrap(), 1);
    let (consumed,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM approval_consumptions WHERE tenant_id = 't1' AND approval_event_id = 'kill-approval'",
    )
    .fetch_one(&admin)
    .await
    .unwrap();
    assert_eq!(
        consumed, 0,
        "backend termination rolls the reservation back"
    );

    let retry_json = event_json_for("kill-call", "consequential_tool_call");
    let retry = append_anchored(
        &admin,
        Request {
            tenant: "t1",
            event_id: "kill-call",
            event_type: "consequential_tool_call",
            event_json: &retry_json,
            consumes_approval: Some("kill-approval"),
        },
        anchors(8, &"a".repeat(64), 3, "registry-head-3"),
        |_| Ok(()),
        Some(|hash: &str, _now: DateTime<Utc>| {
            Ok::<String, String>(format!("authorization-{hash}"))
        }),
    )
    .await
    .unwrap();
    assert!(retry.authorization_json.is_some());
    assert_eq!(verify_chain(&admin, "t1").await.unwrap(), 2);
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn transactional_postgres_throughput() {
    use serde_json::json;
    use std::io::Write;
    use std::time::Instant;

    let (url, _) = fresh().await;
    let pools = hosts(&url, 4).await;
    let postgres_version: (String,) = sqlx::query_as("SELECT version()")
        .fetch_one(&pools[0])
        .await
        .unwrap();
    let raw_path = std::env::var_os("AIGOV_PG_BENCHMARK_OUT");
    let mut raw = raw_path.map(|path| {
        std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(path)
            .unwrap()
    });

    for repetition in 1_i64..=3 {
        let start = Instant::now();
        let mut tasks = Vec::new();
        for (worker, pool) in pools.iter().cloned().enumerate() {
            tasks.push(tokio::spawn(async move {
                let mut samples = Vec::new();
                for i in 0..250 {
                    let id = format!("bench-r{repetition}-{worker}-{i}");
                    let event_json = json!({
                        "event_id": id,
                        "event_type": "ai_discovery_reported",
                        "run": "benchmark",
                        "repetition": repetition
                    })
                    .to_string();
                    let started = Instant::now();
                    append(
                        &pool,
                        Request {
                            tenant: "benchmark-tenant",
                            event_id: &id,
                            event_type: "ai_discovery_reported",
                            event_json: &event_json,
                            consumes_approval: None,
                        },
                        no_sign(),
                    )
                    .await
                    .unwrap();
                    samples.push(started.elapsed().as_secs_f64() * 1000.0);
                }
                samples
            }));
        }

        let mut latencies = Vec::with_capacity(1000);
        for task in tasks {
            latencies.extend(task.await.unwrap());
        }
        let elapsed = start.elapsed().as_secs_f64();
        assert_eq!(latencies.len(), 1000);
        assert_eq!(
            verify_chain(&pools[0], "benchmark-tenant").await.unwrap(),
            repetition * 1000
        );
        latencies.sort_by(f64::total_cmp);
        let result = json!({
            "schema_version": 1,
            "benchmark": "transactional-postgres-ledger",
            "repetition": repetition,
            "events": latencies.len(),
            "workers": 4,
            "elapsed_seconds": elapsed,
            "events_per_second": latencies.len() as f64 / elapsed,
            "p50_ms": (latencies[499] + latencies[500]) / 2.0,
            "p95_ms": latencies[949],
            "p99_ms": latencies[989],
            "latencies_ms": latencies,
            "checkpoint_verified": true,
            "platform": { "os": std::env::consts::OS, "arch": std::env::consts::ARCH },
            "available_parallelism": std::thread::available_parallelism().map(|n| n.get()).ok(),
            "rustc": std::env::var("AIGOV_RUSTC_VERSION").unwrap_or_else(|_| "unknown".into()),
            "postgres_version": postgres_version.0,
            "limitations": ["CI-host synthetic workload; not production capacity", "one disposable PostgreSQL service; no network partition or failover measured"]
        });
        println!("POSTGRES_LEDGER_BENCHMARK {result}");
        if let Some(file) = raw.as_mut() {
            writeln!(file, "{result}").unwrap();
            file.flush().unwrap();
        }
    }
}
