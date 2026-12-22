//! PostgreSQL-backed revision history: the time a policy revision was accepted is recorded by the database,
//! survives the anchor advancing, and cannot be rewritten. These tests are ignored by default and run against a
//! throwaway PostgreSQL server named by `AIGOV_TEST_PG_ADMIN_URL`:
//!   AIGOV_TEST_PG_ADMIN_URL=postgres://... cargo test --locked --test policy_history_pg -- --ignored
//! Synthetic data only.

mod common;

use aigov_audit::db;
use aigov_audit::policy_anchor::{accepted_at, reconcile_and_commit, PendingAnchor};
use sqlx::postgres::PgPoolOptions;
use std::path::{Path, PathBuf};

const D1: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const D2: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const POLICY: &str = "history-policy";

fn pending(ledger: &Path, version: &str, digest: &str) -> PendingAnchor {
    PendingAnchor {
        ledger_dir: ledger.to_path_buf(),
        policy_id: POLICY.to_string(),
        version_raw: version.to_string(),
        digest_sha256: digest.to_string(),
    }
}

async fn fresh_pool() -> sqlx::PgPool {
    let url = common::fresh_database_url()
        .await
        .expect("AIGOV_TEST_PG_ADMIN_URL must be set for ignored PostgreSQL tests");
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&url)
        .await
        .expect("connect");
    db::run_sqlx_migrations(&pool).await.expect("migrations");
    pool
}

fn ledger(tmp: &tempfile::TempDir) -> PathBuf {
    let dir = tmp.path().join("ledger");
    std::fs::create_dir(&dir).unwrap();
    dir
}

#[tokio::test]
#[ignore = "requires AIGOV_TEST_PG_ADMIN_URL (PostgreSQL)"]
async fn each_accepted_revision_is_recorded_once_with_the_database_time() {
    let pool = fresh_pool().await;
    let tmp = tempfile::tempdir().unwrap();
    let l = ledger(&tmp);
    reconcile_and_commit(&pool, &pending(&l, "1", D1))
        .await
        .unwrap();
    let first = accepted_at(&pool, POLICY, 1, D1)
        .await
        .unwrap()
        .expect("revision 1 recorded");
    reconcile_and_commit(&pool, &pending(&l, "2", D2))
        .await
        .unwrap();
    // Advancing the anchor does not rewrite revision 1's acceptance time.
    assert_eq!(
        accepted_at(&pool, POLICY, 1, D1).await.unwrap(),
        Some(first)
    );
    let second = accepted_at(&pool, POLICY, 2, D2)
        .await
        .unwrap()
        .expect("revision 2 recorded");
    assert!(second >= first);
    // A revision is never recorded under a digest it was not accepted with.
    assert_eq!(accepted_at(&pool, POLICY, 1, D2).await.unwrap(), None);
}

#[tokio::test]
#[ignore = "requires AIGOV_TEST_PG_ADMIN_URL (PostgreSQL)"]
async fn the_history_is_append_only() {
    let pool = fresh_pool().await;
    let tmp = tempfile::tempdir().unwrap();
    let l = ledger(&tmp);
    reconcile_and_commit(&pool, &pending(&l, "1", D1))
        .await
        .unwrap();
    let rewrite =
        sqlx::query("update policy_revision_history set accepted_at = now() where policy_id = $1")
            .bind(POLICY)
            .execute(&pool)
            .await;
    assert!(rewrite.is_err(), "an UPDATE of the history must be refused");
    let delete = sqlx::query("delete from policy_revision_history where policy_id = $1")
        .bind(POLICY)
        .execute(&pool)
        .await;
    assert!(delete.is_err(), "a DELETE of the history must be refused");
    assert!(accepted_at(&pool, POLICY, 1, D1).await.unwrap().is_some());
}
