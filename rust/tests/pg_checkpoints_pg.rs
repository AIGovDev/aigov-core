//! Signed checkpoints on the database-authoritative ledger, against a real PostgreSQL database (opt-in, `--ignored`).
//! Requires AIGOV_TEST_PG_ADMIN_URL (a disposable database is created per test) and a synchronous standby, as pg_ledger_pg does.
//! The "database administrator" tests disable triggers on purpose, to model the documented trust model: a DBA can rewrite rows,
//! and the checkpoint chain must make that visible.
mod common;

use aigov_audit::audit_store::genesis_hash;
use aigov_audit::crypto_trust::{load_trust, public_keys_for_seeds, TrustStore};
use aigov_audit::db;
use aigov_audit::ledger_checkpoint::CheckpointSigner;
use aigov_audit::pg_checkpoints::{append_gate, checkpoint_if_due, verify_db_checkpoints, Created};
use aigov_audit::pg_ledger::{append, Pins, Request};
use aigov_audit::schema::EvidenceEvent;
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{DateTime, Utc};
use serde_json::json;
use sqlx::postgres::PgPoolOptions;
use std::collections::HashSet;

const OP_ED: [u8; 32] = [0xf1; 32];
const OP_ML: [u8; 32] = [0xf2; 32];
const ROGUE_ED: [u8; 32] = [0xf3; 32];
const ROGUE_ML: [u8; 32] = [0xf4; 32];

fn at(s: &str) -> DateTime<Utc> {
    s.parse().unwrap()
}

fn now() -> DateTime<Utc> {
    at("2030-01-01T00:00:00Z")
}

fn key(ed: &[u8; 32], ml: &[u8; 32]) -> serde_json::Value {
    let (e, m) = public_keys_for_seeds(ed, ml).unwrap();
    json!({"profile": "hybrid-v1", "ed25519_public_key_base64": STANDARD.encode(e), "ml_dsa_65_public_key_base64": STANDARD.encode(m), "purposes": ["ledger_checkpoint"], "active_from_utc": "2020-01-01T00:00:00Z", "active_until_utc": null, "revoked_at_utc": null})
}

fn operator_trust() -> TrustStore {
    load_trust(&json!({"schema": "aigov.crypto_trust.v2", "issuers": [{"issuer_id": "ops", "keys": [key(&OP_ED, &OP_ML)]}]})).unwrap()
}

fn signer(t: &TrustStore) -> CheckpointSigner<'_> {
    CheckpointSigner {
        issuer_id: "ops",
        signer: "operator",
        created_at_utc: "2029-01-01T00:00:00Z",
        ed25519_seed: &OP_ED,
        ml_dsa_65_seed: &OP_ML,
        trust: t,
        now: at("2029-01-01T00:00:00Z"),
    }
}

fn ok_check(_: &[EvidenceEvent]) -> Result<(), String> {
    Ok(())
}

fn event_json(id: &str) -> String {
    format!(
        r#"{{"event_id":"{id}","event_type":"ai_discovery_reported","ts_utc":"2026-11-29T10:00:00Z","actor":"a","system":"s","run_id":"r","payload":{{}}}}"#
    )
}

async fn fresh() -> (String, sqlx::PgPool) {
    let url = common::fresh_database_url()
        .await
        .expect("AIGOV_TEST_PG_ADMIN_URL");
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .acquire_timeout(std::time::Duration::from_secs(10))
        .connect(&url)
        .await
        .expect("connect");
    db::run_sqlx_migrations(&pool).await.expect("migrations");
    (url, pool)
}

async fn append_n(pool: &sqlx::PgPool, tenant: &str, from: usize, n: usize) {
    for i in from..from + n {
        let id = format!("e{i}");
        let json = event_json(&id);
        append(
            pool,
            Request {
                tenant,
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
            None::<fn(&str, DateTime<Utc>) -> Result<aigov_audit::pg_ledger::Signed, String>>,
        )
        .await
        .unwrap_or_else(|e| panic!("append {id}: {e:?}"));
    }
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn checkpoints_follow_appends_and_verify_against_the_database() {
    let (_, pool) = fresh().await;
    let t = operator_trust();
    append_n(&pool, "t1", 0, 3).await;
    assert!(matches!(
        checkpoint_if_due(&pool, "t1", 3, &signer(&t))
            .await
            .unwrap(),
        Created::Recorded {
            sequence: 0,
            record_count: 3
        }
    ));
    append_n(&pool, "t1", 3, 3).await;
    assert!(matches!(
        checkpoint_if_due(&pool, "t1", 3, &signer(&t))
            .await
            .unwrap(),
        Created::Recorded {
            sequence: 1,
            record_count: 6
        }
    ));
    let v = verify_db_checkpoints(&pool, "t1", &t, now(), now())
        .await
        .unwrap();
    assert_eq!(
        (v.checkpoints, v.last_record_count, v.ledger_records),
        (2, 6, 6)
    );
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn a_checkpoint_is_not_taken_until_the_interval_and_is_not_repeated() {
    let (_, pool) = fresh().await;
    let t = operator_trust();
    append_n(&pool, "t1", 0, 2).await;
    assert_eq!(
        checkpoint_if_due(&pool, "t1", 5, &signer(&t))
            .await
            .unwrap(),
        Created::NotDue
    );
    append_n(&pool, "t1", 2, 3).await;
    assert!(matches!(
        checkpoint_if_due(&pool, "t1", 5, &signer(&t))
            .await
            .unwrap(),
        Created::Recorded { .. }
    ));
    assert_eq!(
        checkpoint_if_due(&pool, "t1", 5, &signer(&t))
            .await
            .unwrap(),
        Created::NotDue,
        "no new checkpoint without new events"
    );
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn a_signing_failure_records_no_checkpoint() {
    let (_, pool) = fresh().await;
    let good = operator_trust();
    append_n(&pool, "t1", 0, 3).await;
    // A signer whose key the trust root does not contain: signing refuses inside the transaction.
    let rogue_trust = load_trust(&json!({"schema": "aigov.crypto_trust.v2", "issuers": [{"issuer_id": "ops", "keys": [key(&ROGUE_ED, &ROGUE_ML)]}]})).unwrap();
    let rogue = CheckpointSigner {
        issuer_id: "ops",
        signer: "rogue",
        created_at_utc: "2029-01-01T00:00:00Z",
        ed25519_seed: &OP_ED,
        ml_dsa_65_seed: &OP_ML,
        trust: &rogue_trust,
        now: at("2029-01-01T00:00:00Z"),
    };
    assert!(checkpoint_if_due(&pool, "t1", 3, &rogue).await.is_err());
    let n: (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM ledger_checkpoints WHERE tenant_id = 't1'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(n.0, 0, "a refused signature leaves no checkpoint row");
    // The next honest attempt succeeds at sequence 0, so the failed attempt consumed no sequence number.
    assert!(matches!(
        checkpoint_if_due(&pool, "t1", 3, &signer(&good))
            .await
            .unwrap(),
        Created::Recorded { sequence: 0, .. }
    ));
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn concurrent_appends_and_checkpoints_stay_consistent() {
    // As the runtime does: each host appends, then tries a checkpoint. Hosts race for the same head lock.
    let (url, pool) = fresh().await;
    let t = operator_trust();
    let landed = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut tasks = Vec::new();
    for h in 0..3usize {
        let url = url.clone();
        let landed = landed.clone();
        tasks.push(tokio::spawn(async move {
            let p = PgPoolOptions::new().max_connections(2).connect(&url).await.unwrap();
            let t = operator_trust();
            for i in 0..10 {
                let id = format!("h{h}-e{i}");
                let json = event_json(&id);
                if append(&p, Request { tenant: "t1", run_id: "r", event_id: &id, event_type: "ai_discovery_reported", event_json: &json, consumes_approval: None, request_digest: "d", principal_id: "p" }, Pins::default(), ok_check, None::<fn(&str, DateTime<Utc>) -> Result<aigov_audit::pg_ledger::Signed, String>>).await.is_ok() {
                    landed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
                // A checkpoint that loses the race for the head lock simply sees the newer head; it must never corrupt the sequence.
                checkpoint_if_due(&p, "t1", 4, &signer(&t)).await.expect("a checkpoint under load must not fail");
            }
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    let _ = checkpoint_if_due(&pool, "t1", 4, &signer(&t))
        .await
        .unwrap();
    let v = verify_db_checkpoints(&pool, "t1", &t, now(), now())
        .await
        .unwrap();
    let total = landed.load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        v.ledger_records as usize, total,
        "every landed append is in the ledger"
    );
    assert!(total >= 25, "appends landed under load (landed {total})");
    assert!(
        v.checkpoints >= 2,
        "several checkpoints were taken under load (got {} for {total} events)",
        v.checkpoints
    );
    let seqs: Vec<(i64,)> = sqlx::query_as(
        "SELECT sequence FROM ledger_checkpoints WHERE tenant_id = 't1' ORDER BY sequence",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(
        seqs.iter().enumerate().all(|(i, s)| s.0 == i as i64),
        "checkpoint sequences are contiguous"
    );
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn a_database_administrator_truncation_is_detected() {
    let (_, pool) = fresh().await;
    let t = operator_trust();
    append_n(&pool, "t1", 0, 4).await;
    checkpoint_if_due(&pool, "t1", 4, &signer(&t))
        .await
        .unwrap();
    // The DBA disables the append-only trigger, removes the last event, and moves the head back to match.
    sqlx::query("ALTER TABLE ledger_events DISABLE TRIGGER ledger_events_no_update")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM ledger_events WHERE tenant_id = 't1' AND seq = 4")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("ALTER TABLE ledger_events ENABLE TRIGGER ledger_events_no_update")
        .execute(&pool)
        .await
        .unwrap();
    let err = verify_db_checkpoints(&pool, "t1", &t, now(), now())
        .await
        .unwrap_err();
    assert!(
        err.contains("sequence gap")
            || err.contains("head")
            || err.contains("truncation")
            || err.contains("fewer"),
        "{err}"
    );
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn a_database_administrator_rewrite_is_detected() {
    let (_, pool) = fresh().await;
    let t = operator_trust();
    append_n(&pool, "t1", 0, 3).await;
    checkpoint_if_due(&pool, "t1", 3, &signer(&t))
        .await
        .unwrap();
    sqlx::query("ALTER TABLE ledger_events DISABLE TRIGGER ledger_events_no_update")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE ledger_events SET event_json = replace(event_json, 'e1', 'x1') WHERE tenant_id = 't1' AND seq = 2").execute(&pool).await.unwrap();
    sqlx::query("ALTER TABLE ledger_events ENABLE TRIGGER ledger_events_no_update")
        .execute(&pool)
        .await
        .unwrap();
    assert!(verify_db_checkpoints(&pool, "t1", &t, now(), now())
        .await
        .is_err());
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn a_forged_or_duplicate_checkpoint_row_is_refused() {
    let (_, pool) = fresh().await;
    let t = operator_trust();
    append_n(&pool, "t1", 0, 2).await;
    checkpoint_if_due(&pool, "t1", 2, &signer(&t))
        .await
        .unwrap();
    // A duplicate sequence is refused by the primary key.
    let row: (String,) = sqlx::query_as(
        "SELECT checkpoint_json FROM ledger_checkpoints WHERE tenant_id = 't1' AND sequence = 0",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let dup = sqlx::query("INSERT INTO ledger_checkpoints (tenant_id, sequence, record_count, chain_head, checkpoint_json) VALUES ('t1', 0, 1, 'x', $1)").bind(&row.0).execute(&pool).await;
    assert!(dup.is_err(), "a second row at the same sequence is refused");
    // A row signed by a key the operator trust root does not contain is refused by the verifier.
    let rogue_trust = load_trust(&json!({"schema": "aigov.crypto_trust.v2", "issuers": [{"issuer_id": "ops", "keys": [key(&ROGUE_ED, &ROGUE_ML)]}]})).unwrap();
    let rogue = CheckpointSigner {
        issuer_id: "ops",
        signer: "rogue",
        created_at_utc: "2029-01-01T00:00:00Z",
        ed25519_seed: &ROGUE_ED,
        ml_dsa_65_seed: &ROGUE_ML,
        trust: &rogue_trust,
        now: at("2029-01-01T00:00:00Z"),
    };
    let genuine: serde_json::Value = serde_json::from_str(&row.0).unwrap();
    let snap = aigov_audit::audit_store::ChainSnapshot {
        record_count: 2,
        head_hash: "h".into(),
        record_hashes: vec![],
    };
    let payload =
        aigov_audit::ledger_checkpoint::build_payload("t1", 1, Some(&genuine["payload"]), &snap)
            .unwrap();
    let envelope = aigov_audit::ledger_checkpoint::sign_checkpoint(&payload, &rogue).unwrap();
    let forged = json!({"envelope": envelope, "payload": payload}).to_string();
    sqlx::query("ALTER TABLE ledger_checkpoints DISABLE TRIGGER ledger_checkpoints_no_update")
        .execute(&pool)
        .await
        .ok();
    sqlx::query("INSERT INTO ledger_checkpoints (tenant_id, sequence, record_count, chain_head, checkpoint_json) VALUES ('t1', 1, 2, 'h', $1)").bind(&forged).execute(&pool).await.unwrap();
    let err = verify_db_checkpoints(&pool, "t1", &t, now(), now())
        .await
        .unwrap_err();
    assert!(
        err.contains("kid_mismatch") || err.contains("key") || err.contains("signature"),
        "{err}"
    );
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn the_checkpoint_table_is_append_only_for_normal_access() {
    let (_, pool) = fresh().await;
    let t = operator_trust();
    append_n(&pool, "t1", 0, 2).await;
    checkpoint_if_due(&pool, "t1", 2, &signer(&t))
        .await
        .unwrap();
    assert!(sqlx::query("DELETE FROM ledger_checkpoints")
        .execute(&pool)
        .await
        .is_err());
    assert!(
        sqlx::query("UPDATE ledger_checkpoints SET record_count = 1")
            .execute(&pool)
            .await
            .is_err()
    );
    assert!(sqlx::query("TRUNCATE ledger_checkpoints")
        .execute(&pool)
        .await
        .is_err());
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn the_gate_refuses_growth_past_the_interval_until_the_checkpoint_is_witnessed() {
    let (_, pool) = fresh().await;
    let t = operator_trust();
    let mut witnessed: HashSet<String> = HashSet::new();
    append_n(&pool, "t1", 0, 1).await;
    append_gate(&pool, "t1", 2, &witnessed)
        .await
        .expect("one unwitnessed event is within the interval");
    append_n(&pool, "t1", 1, 1).await;
    let err = append_gate(&pool, "t1", 2, &witnessed).await.unwrap_err();
    assert!(err.contains("fail closed"), "{err}");
    // The checkpoint is recorded and then witnessed (the caller adds its digest after verifying a receipt).
    checkpoint_if_due(&pool, "t1", 2, &signer(&t))
        .await
        .unwrap();
    let row: (String,) = sqlx::query_as(
        "SELECT checkpoint_json FROM ledger_checkpoints WHERE tenant_id = 't1' AND sequence = 0",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let payload = serde_json::from_str::<serde_json::Value>(&row.0).unwrap()["payload"].clone();
    witnessed.insert(aigov_audit::crypto_trust::payload_digest(&payload).unwrap());
    append_gate(&pool, "t1", 2, &witnessed)
        .await
        .expect("witnessed: growth may resume");
    let _ = genesis_hash();
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn a_ledger_without_checkpoints_is_unchanged_and_still_verifies() {
    let (_, pool) = fresh().await;
    let t = operator_trust();
    append_n(&pool, "t1", 0, 3).await;
    let v = verify_db_checkpoints(&pool, "t1", &t, now(), now())
        .await
        .unwrap();
    assert_eq!((v.checkpoints, v.ledger_records), (0, 3));
    assert_eq!(
        aigov_audit::pg_ledger::verify_chain(&pool, "t1")
            .await
            .unwrap(),
        3
    );
}
