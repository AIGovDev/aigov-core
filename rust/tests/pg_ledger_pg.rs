//! Database-authoritative ledger: concurrency, single use, idempotent retry, and failure at the transaction boundaries.
//! Each "host" is a separate connection pool to one database, as independent Core instances would be.
//! Requires AIGOV_TEST_PG_ADMIN_URL (a disposable database is created per test). Run with --ignored.

mod common;

use aigov_audit::db;
use aigov_audit::pg_ledger::{
    append, append_stamped, verify_chain, AppendError, Pins, PolicyPin, RegistryPin, Request,
    Signed,
};
use aigov_audit::schema::EvidenceEvent;

fn ok_check(_: &[EvidenceEvent]) -> Result<(), String> {
    Ok(())
}
use chrono::{DateTime, Utc};
use sqlx::postgres::PgPoolOptions;

type NoSign = fn(&str, DateTime<Utc>) -> Result<Signed, String>;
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
                let r = append(
                    &pool,
                    Request {
                        tenant: "t1",
                        run_id: "r",
                        event_id: &id,
                        event_type: "ai_discovery_reported",
                        event_json: &json,
                        consumes_approval: None,
                        request_digest: "d",
                        principal_id: "p",
                    },
                    Pins::default(),
                    ok_check,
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
                    run_id: "r",
                    event_id: "same-id",
                    event_type: "ai_discovery_reported",
                    event_json: &json,
                    consumes_approval: None,
                    request_digest: "d",
                    principal_id: "p",
                },
                Pins::default(),
                ok_check,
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
            Err(AppendError::Duplicate(_)) => dup += 1,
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
    let appr = event_json_typed("appr-1", "human_approved");
    let approval = append(
        &pools[0],
        Request {
            tenant: "t1",
            run_id: "r",
            event_id: "appr-1",
            event_type: "human_approved",
            event_json: &appr,
            consumes_approval: None,
            request_digest: "d",
            principal_id: "p",
        },
        Pins::default(),
        ok_check,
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
                let json = event_json_typed(&id, "consequential_tool_call");
                let sign = Some(|hash: &str, t: DateTime<Utc>| {
                    Ok::<Signed, String>(Signed {
                        authorization_json: format!("auth-{}", &hash[..8]),
                        expires_at: t + chrono::Duration::seconds(60),
                    })
                });
                append(
                    &pool,
                    Request {
                        tenant: "t1",
                        run_id: "r",
                        event_id: &id,
                        event_type: "consequential_tool_call",
                        event_json: &json,
                        consumes_approval: Some("appr-1"),
                        request_digest: "d",
                        principal_id: "p",
                    },
                    Pins::default(),
                    ok_check,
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

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn a_retry_after_a_lost_response_returns_the_stored_authorization() {
    let (url, pool) = fresh().await;
    let appr = event_json_typed("appr-2", "human_approved");
    append(
        &pool,
        Request {
            tenant: "t1",
            run_id: "r",
            event_id: "appr-2",
            event_type: "human_approved",
            event_json: &appr,
            consumes_approval: None,
            request_digest: "d",
            principal_id: "p",
        },
        Pins::default(),
        ok_check,
        no_sign(),
    )
    .await
    .unwrap();
    let json = event_json_typed("call-x", "consequential_tool_call");
    let first = append(
        &pool,
        Request {
            tenant: "t1",
            run_id: "r",
            event_id: "call-x",
            event_type: "consequential_tool_call",
            event_json: &json,
            consumes_approval: Some("appr-2"),
            request_digest: "d",
            principal_id: "p",
        },
        Pins::default(),
        ok_check,
        Some(|h: &str, t: DateTime<Utc>| {
            Ok::<Signed, String>(Signed {
                authorization_json: format!("auth-{}", &h[..8]),
                expires_at: t + chrono::Duration::seconds(60),
            })
        }),
    )
    .await
    .unwrap();
    // The response was lost; the client retries with the same event id and a different signer. The stored answer is returned.
    let retry = append(
        &pool,
        Request {
            tenant: "t1",
            run_id: "r",
            event_id: "call-x",
            event_type: "consequential_tool_call",
            event_json: &json,
            consumes_approval: Some("appr-2"),
            request_digest: "d",
            principal_id: "p",
        },
        Pins::default(),
        ok_check,
        Some(|_h: &str, t: DateTime<Utc>| {
            Ok::<Signed, String>(Signed {
                authorization_json: "DIFFERENT".to_string(),
                expires_at: t + chrono::Duration::seconds(60),
            })
        }),
    )
    .await;
    match &retry {
        Err(AppendError::Duplicate(stored)) => {
            assert_eq!(stored.authorization_json, first.authorization_json)
        }
        other => panic!("expected a duplicate, got {other:?}"),
    }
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
    let appr = event_json_typed("appr-3", "human_approved");
    append(
        &pool,
        Request {
            tenant: "t1",
            run_id: "r",
            event_id: "appr-3",
            event_type: "human_approved",
            event_json: &appr,
            consumes_approval: None,
            request_digest: "d",
            principal_id: "p",
        },
        Pins::default(),
        ok_check,
        no_sign(),
    )
    .await
    .unwrap();
    let json = event_json_typed("call-refused", "consequential_tool_call");
    let refused = append(
        &pool,
        Request {
            tenant: "t1",
            run_id: "r",
            event_id: "call-refused",
            event_type: "consequential_tool_call",
            event_json: &json,
            consumes_approval: Some("appr-3"),
            request_digest: "d",
            principal_id: "p",
        },
        Pins::default(),
        ok_check,
        Some(|_h: &str, _t: DateTime<Utc>| Err::<Signed, String>("key retired".to_string())),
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
            run_id: "r",
            event_id: "call-later",
            event_type: "consequential_tool_call",
            event_json: &event_json_typed("call-later", "consequential_tool_call"),
            consumes_approval: Some("appr-3"),
            request_digest: "d",
            principal_id: "p",
        },
        Pins::default(),
        ok_check,
        Some(|h: &str, t: DateTime<Utc>| {
            Ok::<Signed, String>(Signed {
                authorization_json: format!("auth-{}", &h[..8]),
                expires_at: t + chrono::Duration::seconds(60),
            })
        }),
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
    let json = event_json_typed("call-noappr", "consequential_tool_call");
    let r = append(
        &pool,
        Request {
            tenant: "t1",
            run_id: "r",
            event_id: "call-noappr",
            event_type: "consequential_tool_call",
            event_json: &json,
            consumes_approval: Some("never-recorded"),
            request_digest: "d",
            principal_id: "p",
        },
        Pins::default(),
        ok_check,
        Some(|h: &str, t: DateTime<Utc>| {
            Ok::<Signed, String>(Signed {
                authorization_json: format!("auth-{}", &h[..8]),
                expires_at: t + chrono::Duration::seconds(60),
            })
        }),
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
            run_id: "r",
            event_id: "unreachable",
            event_type: "ai_discovery_reported",
            event_json: &json,
            consumes_approval: None,
            request_digest: "d",
            principal_id: "p",
        },
        Pins::default(),
        ok_check,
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

// ---- Pins to the policy revision and the registry head: refused in the same transaction, nothing recorded ----

const D1: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const D2: &str = "2222222222222222222222222222222222222222222222222222222222222222";

async fn tenant_event_count(pool: &sqlx::PgPool, tenant: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM ledger_events WHERE tenant_id = $1")
        .bind(tenant)
        .fetch_one(pool)
        .await
        .expect("count")
}

async fn set_policy_anchor(pool: &sqlx::PgPool, policy: &str, revision: i64, digest: &str) {
    sqlx::query(
        "INSERT INTO policy_revision_anchor (policy_id, revision, digest_sha256) VALUES ($1, $2, $3) \
         ON CONFLICT (policy_id) DO UPDATE SET revision = EXCLUDED.revision, digest_sha256 = EXCLUDED.digest_sha256",
    )
    .bind(policy)
    .bind(revision)
    .bind(digest)
    .execute(pool)
    .await
    .expect("anchor");
}

async fn set_registry_anchor(pool: &sqlx::PgPool, registry: &str, seq: i64, head: &str) {
    sqlx::query(
        "INSERT INTO key_registry_anchor (registry_id, seq, head_hash) VALUES ($1, $2, $3) \
         ON CONFLICT (registry_id) DO UPDATE SET seq = EXCLUDED.seq, head_hash = EXCLUDED.head_hash",
    )
    .bind(registry)
    .bind(seq)
    .bind(head)
    .execute(pool)
    .await
    .expect("registry anchor");
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn a_superseded_policy_revision_is_refused_and_records_nothing() {
    let (_url, pool) = fresh().await;
    set_policy_anchor(&pool, "p1", 2, D2).await;
    let pins = [PolicyPin {
        policy_id: "p1",
        revision: 1,
        digest_sha256: D1,
    }];
    let ej = event_json("pin-old-rev");
    let r = append(
        &pool,
        Request {
            tenant: "t1",
            run_id: "r",
            event_id: "pin-old-rev",
            event_type: "ai_discovery_reported",
            event_json: &ej,
            consumes_approval: None,
            request_digest: "d",
            principal_id: "p",
        },
        Pins {
            policies: &pins,
            registry: None,
            authorization: None,
        },
        ok_check,
        no_sign(),
    )
    .await;
    assert!(matches!(r, Err(AppendError::AnchorSuperseded(_))), "{r:?}");
    assert_eq!(tenant_event_count(&pool, "t1").await, 0);
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn a_policy_digest_that_differs_at_the_anchored_revision_is_refused() {
    let (_url, pool) = fresh().await;
    set_policy_anchor(&pool, "p2", 3, D2).await;
    let pins = [PolicyPin {
        policy_id: "p2",
        revision: 3,
        digest_sha256: D1,
    }];
    let ej = event_json("pin-digest");
    let r = append(
        &pool,
        Request {
            tenant: "t1",
            run_id: "r",
            event_id: "pin-digest",
            event_type: "ai_discovery_reported",
            event_json: &ej,
            consumes_approval: None,
            request_digest: "d",
            principal_id: "p",
        },
        Pins {
            policies: &pins,
            registry: None,
            authorization: None,
        },
        ok_check,
        no_sign(),
    )
    .await;
    assert!(matches!(r, Err(AppendError::AnchorSuperseded(_))), "{r:?}");
    assert_eq!(tenant_event_count(&pool, "t1").await, 0);
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn a_host_that_serves_a_revision_ahead_of_the_anchor_is_unavailable_not_authorized() {
    let (_url, pool) = fresh().await;
    set_policy_anchor(&pool, "p3", 1, D1).await;
    let pins = [PolicyPin {
        policy_id: "p3",
        revision: 2,
        digest_sha256: D2,
    }];
    let ej = event_json("pin-ahead");
    let r = append(
        &pool,
        Request {
            tenant: "t1",
            run_id: "r",
            event_id: "pin-ahead",
            event_type: "ai_discovery_reported",
            event_json: &ej,
            consumes_approval: None,
            request_digest: "d",
            principal_id: "p",
        },
        Pins {
            policies: &pins,
            registry: None,
            authorization: None,
        },
        ok_check,
        no_sign(),
    )
    .await;
    assert!(matches!(r, Err(AppendError::AnchorUnavailable(_))), "{r:?}");
    assert_eq!(tenant_event_count(&pool, "t1").await, 0);
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn a_policy_with_no_anchor_row_is_unavailable() {
    let (_url, pool) = fresh().await;
    let pins = [PolicyPin {
        policy_id: "never-anchored",
        revision: 1,
        digest_sha256: D1,
    }];
    let ej = event_json("pin-missing");
    let r = append(
        &pool,
        Request {
            tenant: "t1",
            run_id: "r",
            event_id: "pin-missing",
            event_type: "ai_discovery_reported",
            event_json: &ej,
            consumes_approval: None,
            request_digest: "d",
            principal_id: "p",
        },
        Pins {
            policies: &pins,
            registry: None,
            authorization: None,
        },
        ok_check,
        no_sign(),
    )
    .await;
    assert!(matches!(r, Err(AppendError::AnchorUnavailable(_))), "{r:?}");
    assert_eq!(tenant_event_count(&pool, "t1").await, 0);
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn a_stale_registry_copy_is_refused_and_the_current_one_is_accepted() {
    let (_url, pool) = fresh().await;
    set_registry_anchor(&pool, "reg", 5, D2).await;
    // A host that verified an older registry head (sequence 4) is refused.
    let stale = Pins {
        policies: &[],
        registry: Some(RegistryPin {
            registry_id: "reg",
            version: 4,
            head_hash: D1,
        }),
            authorization: None,
        };
    let ej = event_json("reg-stale");
    let r = append(
        &pool,
        Request {
            tenant: "t1",
            run_id: "r",
            event_id: "reg-stale",
            event_type: "ai_discovery_reported",
            event_json: &ej,
            consumes_approval: None,
            request_digest: "d",
            principal_id: "p",
        },
        stale,
        ok_check,
        no_sign(),
    )
    .await;
    assert!(matches!(r, Err(AppendError::RegistryStale(_))), "{r:?}");
    assert_eq!(tenant_event_count(&pool, "t1").await, 0);

    // The registry head that the anchor names is accepted.
    let current = Pins {
        policies: &[],
        registry: Some(RegistryPin {
            registry_id: "reg",
            version: 5,
            head_hash: D2,
        }),
            authorization: None,
        };
    let ok = append(
        &pool,
        Request {
            tenant: "t1",
            run_id: "r",
            event_id: "reg-current",
            event_type: "ai_discovery_reported",
            event_json: &event_json("reg-current"),
            consumes_approval: None,
            request_digest: "d",
            principal_id: "p",
        },
        current,
        ok_check,
        no_sign(),
    )
    .await;
    assert!(ok.is_ok(), "{ok:?}");
    assert_eq!(tenant_event_count(&pool, "t1").await, 1);
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn a_policy_rejection_under_the_lock_records_nothing() {
    let (_url, pool) = fresh().await;
    let ej = event_json("rejected");
    let reject = |_: &[EvidenceEvent]| -> Result<(), String> {
        Err("policy_violation: refused by the run's history".to_string())
    };
    let r = append(
        &pool,
        Request {
            tenant: "t1",
            run_id: "r",
            event_id: "rejected",
            event_type: "ai_discovery_reported",
            event_json: &ej,
            consumes_approval: None,
            request_digest: "d",
            principal_id: "p",
        },
        Pins::default(),
        reject,
        no_sign(),
    )
    .await;
    assert!(matches!(r, Err(AppendError::PolicyRejected(_))), "{r:?}");
    assert_eq!(tenant_event_count(&pool, "t1").await, 0);
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn a_tenant_cannot_consume_another_tenants_approval() {
    let (_url, pool) = fresh().await;
    // An approval recorded for tenant t1.
    let approval = "human_approved-t1";
    let aj = event_json(approval).replace("ai_discovery_reported", "human_approved");
    append(
        &pool,
        Request {
            tenant: "t1",
            run_id: "r",
            event_id: approval,
            event_type: "human_approved",
            event_json: &aj,
            consumes_approval: None,
            request_digest: "d",
            principal_id: "p",
        },
        Pins::default(),
        ok_check,
        no_sign(),
    )
    .await
    .expect("approval recorded for t1");

    // Tenant t2 tries to consume it. Tenant scope is part of every key: the approval is not found for t2.
    let cj = event_json_typed("call-from-t2", "consequential_tool_call");
    let r = append(
        &pool,
        Request {
            tenant: "t2",
            run_id: "r",
            event_id: "call-from-t2",
            event_type: "consequential_tool_call",
            event_json: &cj,
            consumes_approval: Some(approval),
            request_digest: "d",
            principal_id: "p",
        },
        Pins::default(),
        ok_check,
        no_sign(),
    )
    .await;
    assert!(matches!(r, Err(AppendError::ApprovalNotFound)), "{r:?}");
    assert_eq!(tenant_event_count(&pool, "t2").await, 0);
    // t1's approval is still unconsumed: a consequential call from t1 can use it once.
    let cj1 = event_json_typed("call-from-t1", "consequential_tool_call");
    let ok = append(
        &pool,
        Request {
            tenant: "t1",
            run_id: "r",
            event_id: "call-from-t1",
            event_type: "consequential_tool_call",
            event_json: &cj1,
            consumes_approval: Some(approval),
            request_digest: "d",
            principal_id: "p",
        },
        Pins::default(),
        ok_check,
        no_sign(),
    )
    .await;
    assert!(ok.is_ok(), "{ok:?}");
}

// Ported from the superseded anchored-append tests of the PR #537 branch: the same guarantees, expressed on this primitive's Pins API.

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn a_conflicting_event_id_replay_returns_the_stored_request_digest_and_records_nothing() {
    let (_url, pool) = fresh().await;
    let original = event_json("same-id");
    append(
        &pool,
        Request {
            tenant: "t1",
            run_id: "r",
            event_id: "same-id",
            event_type: "ai_discovery_reported",
            event_json: &original,
            consumes_approval: None,
            request_digest: "digest-original",
            principal_id: "p",
        },
        Pins::default(),
        ok_check,
        no_sign(),
    )
    .await
    .unwrap();
    // The same event id with a changed request: nothing is written, and the stored digest tells the caller which request was recorded.
    let r = append(
        &pool,
        Request {
            tenant: "t1",
            run_id: "r",
            event_id: "same-id",
            event_type: "ai_discovery_reported",
            event_json: &original,
            consumes_approval: None,
            request_digest: "digest-changed",
            principal_id: "p",
        },
        Pins::default(),
        ok_check,
        no_sign(),
    )
    .await;
    match r {
        Err(AppendError::Duplicate(stored)) => assert_eq!(stored.request_digest, "digest-original"),
        other => panic!("expected a duplicate with the stored digest, got {other:?}"),
    }
    assert_eq!(verify_chain(&pool, "t1").await.unwrap(), 1);
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn a_substituted_registry_head_at_the_anchored_sequence_is_refused() {
    let (_url, pool) = fresh().await;
    set_registry_anchor(&pool, "reg", 9, D2).await;
    let substituted = Pins {
        policies: &[],
        registry: Some(RegistryPin {
            registry_id: "reg",
            version: 9,
            head_hash: D1,
        }),
            authorization: None,
        };
    let ej = event_json("reg-substituted");
    let r = append(
        &pool,
        Request {
            tenant: "t1",
            run_id: "r",
            event_id: "reg-substituted",
            event_type: "ai_discovery_reported",
            event_json: &ej,
            consumes_approval: None,
            request_digest: "d",
            principal_id: "p",
        },
        substituted,
        ok_check,
        no_sign(),
    )
    .await;
    assert!(matches!(r, Err(AppendError::RegistryStale(_))), "{r:?}");
    assert_eq!(tenant_event_count(&pool, "t1").await, 0);
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn a_missing_registry_anchor_is_unavailable_and_records_nothing() {
    let (_url, pool) = fresh().await;
    set_policy_anchor(&pool, "p1", 8, D1).await;
    let pins = Pins {
        policies: &[PolicyPin {
            policy_id: "p1",
            revision: 8,
            digest_sha256: D1,
        }],
        registry: Some(RegistryPin {
            registry_id: "never-anchored",
            version: 0,
            head_hash: "GENESIS",
        }),
            authorization: None,
        };
    let ej = event_json("registry-missing");
    let r = append(
        &pool,
        Request {
            tenant: "t1",
            run_id: "r",
            event_id: "registry-missing",
            event_type: "ai_discovery_reported",
            event_json: &ej,
            consumes_approval: None,
            request_digest: "d",
            principal_id: "p",
        },
        pins,
        ok_check,
        no_sign(),
    )
    .await;
    assert!(matches!(r, Err(AppendError::AnchorUnavailable(_))), "{r:?}");
    assert_eq!(tenant_event_count(&pool, "t1").await, 0);
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn a_stamped_event_that_names_another_event_is_refused_inside_the_transaction() {
    let (_url, pool) = fresh().await;
    let stamp =
        |_now: DateTime<Utc>| -> Result<String, String> { Ok(event_json("a-different-id")) };
    let r = append_stamped(
        &pool,
        Request {
            tenant: "t1",
            run_id: "r",
            event_id: "requested-id",
            event_type: "ai_discovery_reported",
            event_json: "",
            consumes_approval: None,
            request_digest: "d",
            principal_id: "p",
        },
        Pins::default(),
        ok_check,
        stamp,
        no_sign(),
    )
    .await;
    assert!(matches!(r, Err(AppendError::Store(_))), "{r:?}");
    assert_eq!(tenant_event_count(&pool, "t1").await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn policy_activation_waits_for_a_pinned_decision_to_commit() {
    use std::sync::mpsc;
    use std::sync::Arc;
    use tokio::sync::Notify;

    let (url, pool) = fresh().await;
    let second_host = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .unwrap();
    set_policy_anchor(&pool, "policy-1", 8, D1).await;
    set_registry_anchor(&pool, "registry-1", 3, D2).await;

    let in_policy_check = Arc::new(Notify::new());
    let signal = in_policy_check.clone();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let writer = pool.clone();
    let append_thread = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let json = event_json("anchor-lock-call");
            let pins = [PolicyPin {
                policy_id: "policy-1",
                revision: 8,
                digest_sha256: D1,
            }];
            append(
                &writer,
                Request {
                    tenant: "t1",
                    run_id: "r",
                    event_id: "anchor-lock-call",
                    event_type: "ai_discovery_reported",
                    event_json: &json,
                    consumes_approval: None,
                    request_digest: "d",
                    principal_id: "p",
                },
                Pins {
                    policies: &pins,
                    registry: Some(RegistryPin {
                        registry_id: "registry-1",
                        version: 3,
                        head_hash: D2,
                    }),
            authorization: None,
        },
                |_: &[EvidenceEvent]| {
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
    .expect("the append reached its policy check under the anchor locks");

    // An activation that moves the policy anchor must take a lock that conflicts with the shared lock the decision holds.
    let mut update = second_host.begin().await.unwrap();
    let result = sqlx::query("SELECT policy_id FROM policy_revision_anchor WHERE policy_id = 'policy-1' FOR NO KEY UPDATE NOWAIT")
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
        "policy activation must be blocked while a pinned decision holds its snapshot"
    );
    assert!(append_result.is_ok(), "{append_result:?}");
    assert_eq!(verify_chain(&pool, "t1").await.unwrap(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn backend_termination_after_reservation_rolls_back_record_and_approval() {
    use std::sync::Arc;
    use tokio::sync::Notify;

    let (url, admin) = fresh().await;
    set_policy_anchor(&admin, "policy-1", 8, D1).await;
    set_registry_anchor(&admin, "registry-1", 3, D2).await;
    let approval = event_json_typed("kill-approval", "human_approved");
    append(
        &admin,
        Request {
            tenant: "t1",
            run_id: "r",
            event_id: "kill-approval",
            event_type: "human_approved",
            event_json: &approval,
            consumes_approval: None,
            request_digest: "d",
            principal_id: "p",
        },
        Pins::default(),
        ok_check,
        no_sign(),
    )
    .await
    .unwrap();

    let writer = sqlx::postgres::PgPoolOptions::new()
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
    let pins = [PolicyPin {
        policy_id: "policy-1",
        revision: 8,
        digest_sha256: D1,
    }];
    let append_task = tokio::spawn(async move {
        let event = event_json_typed("kill-call", "consequential_tool_call");
        append(
            &writer,
            Request {
                tenant: "t1",
                run_id: "r",
                event_id: "kill-call",
                event_type: "consequential_tool_call",
                event_json: &event,
                consumes_approval: Some("kill-approval"),
                request_digest: "d",
                principal_id: "p",
            },
            Pins {
                policies: &pins,
                registry: Some(RegistryPin {
                    registry_id: "registry-1",
                    version: 3,
                    head_hash: D2,
                }),
            authorization: None,
        },
            ok_check,
            Some(move |hash: &str, now: DateTime<Utc>| {
                notify_signing.notify_one();
                std::thread::sleep(std::time::Duration::from_secs(2));
                Ok::<Signed, String>(Signed {
                    authorization_json: format!("authorization-{hash}"),
                    expires_at: now + chrono::Duration::seconds(60),
                })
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
    let (consumed,): (i64,) = sqlx::query_as("SELECT count(*) FROM approval_consumptions WHERE tenant_id = 't1' AND approval_event_id = 'kill-approval'")
        .fetch_one(&admin)
        .await
        .unwrap();
    assert_eq!(
        consumed, 0,
        "backend termination rolls the reservation back"
    );

    // The retry of the same request is accepted once, and consumes the approval exactly once.
    let retry_event = event_json_typed("kill-call", "consequential_tool_call");
    let retry = append(
        &admin,
        Request {
            tenant: "t1",
            run_id: "r",
            event_id: "kill-call",
            event_type: "consequential_tool_call",
            event_json: &retry_event,
            consumes_approval: Some("kill-approval"),
            request_digest: "d",
            principal_id: "p",
        },
        Pins {
            policies: &pins,
            registry: Some(RegistryPin {
                registry_id: "registry-1",
                version: 3,
                head_hash: D2,
            }),
            authorization: None,
        },
        ok_check,
        Some(|hash: &str, now: DateTime<Utc>| {
            Ok::<Signed, String>(Signed {
                authorization_json: format!("authorization-{hash}"),
                expires_at: now + chrono::Duration::seconds(60),
            })
        }),
    )
    .await
    .unwrap();
    assert!(retry.authorization_json.is_some());
    assert_eq!(verify_chain(&admin, "t1").await.unwrap(), 2);
}

/// A complete evidence event of the given type, for tests that need a specific event type (the record must name the request's type).
fn event_json_typed(id: &str, event_type: &str) -> String {
    format!(
        r#"{{"event_id":"{id}","event_type":"{event_type}","ts_utc":"2026-11-29T10:00:00Z","actor":"a","system":"s","run_id":"r","payload":{{}}}}"#
    )
}
