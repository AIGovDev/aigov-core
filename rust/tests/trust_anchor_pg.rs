//! The trust manifest's freshness anchor against a real PostgreSQL database (opt-in, `--ignored`). Requires AIGOV_TEST_PG_ADMIN_URL; a
//! disposable database is created per test. The version rule itself is tested in src/trust_manifest.rs; these tests cover what the
//! database adds: the row lock, the transition record, refusals that write nothing, persistence, and the database-level guards.
mod common;

use aigov_audit::crypto_trust::{load_trust, public_keys_for_seeds};
use aigov_audit::db;
use aigov_audit::trust_anchor::{accept, read_anchor, AcceptError};
use aigov_audit::trust_manifest::{Accepted, Anchor, Refusal, Transition};
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{Duration, Utc};
use serde_json::json;
use sqlx::postgres::PgPoolOptions;

fn digest(c: char) -> String {
    std::iter::repeat(c).take(64).collect()
}

fn installed_trust() -> serde_json::Value {
    let (ed, ml) = ([0x71u8; 32], [0x72u8; 32]);
    let (ed_pub, ml_pub) = public_keys_for_seeds(&ed, &ml).unwrap();
    json!({"schema": "aigov.crypto_trust.v3", "issuers": [{"issuer_id": "core-authorization/execution_authorization", "keys": [{
        "profile": "hybrid-v1",
        "ed25519_public_key_base64": STANDARD.encode(ed_pub),
        "ml_dsa_65_public_key_base64": STANDARD.encode(ml_pub),
        "purposes": ["execution_authorization"], "tenants": ["tenant-a"],
        "active_from_utc": "2020-01-01T00:00:00Z", "active_until_utc": null, "revoked_at_utc": null}]}]})
}

/// An accepted manifest as the verifier would return it. The storage does not re-verify the signature; the verifier's own tests do.
fn accepted(version: u64, digest_text: &str, previous: Option<&str>) -> Accepted {
    Accepted {
        version,
        digest: digest_text.to_string(),
        previous_digest: previous.map(str::to_string),
        expires_at: Utc::now() + Duration::days(30),
        trust: load_trust(&installed_trust()).unwrap(),
        identity: aigov_audit::identity_assertion::GatewayTrust::default(),
    }
}

async fn pool_for(url: &str) -> sqlx::PgPool {
    let pool = PgPoolOptions::new().max_connections(4).connect(url).await.expect("connect");
    db::run_sqlx_migrations(&pool).await.expect("migrations");
    pool
}

async fn database() -> Option<String> {
    common::fresh_database_url().await
}

async fn transition_count(pool: &sqlx::PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM trust_transitions").fetch_one(pool).await.unwrap()
}

fn bootstrap() -> Anchor {
    Anchor { version: 1, digest: digest('1') }
}

#[tokio::test]
#[ignore = "PostgreSQL: run with --ignored and AIGOV_TEST_PG_ADMIN_URL"]
async fn bootstrap_then_advance_records_each_transition_and_the_anchor_persists() {
    let Some(url) = database().await else { return };
    let pool = pool_for(&url).await;
    assert_eq!(read_anchor(&pool).await.unwrap(), None);

    let t1 = accept(&pool, &bootstrap(), &accepted(1, &digest('1'), None), "ops-admin", "first install").await.unwrap();
    assert_eq!(t1, Transition::Bootstrapped);
    let t2 = accept(&pool, &bootstrap(), &accepted(2, &digest('2'), Some(&digest('1'))), "ops-admin", "rotate key").await.unwrap();
    assert_eq!(t2, Transition::Advanced { from: 1 });

    assert_eq!(transition_count(&pool).await, 2);
    let kinds: Vec<String> = sqlx::query_scalar("SELECT kind FROM trust_transitions ORDER BY seq").fetch_all(&pool).await.unwrap();
    assert_eq!(kinds, vec!["bootstrap", "advance"]);

    // A new connection pool, as after a restart, reads the same anchor.
    let fresh = pool_for(&url).await;
    let anchor = read_anchor(&fresh).await.unwrap().expect("anchor persists");
    assert_eq!((anchor.version, anchor.digest), (2, digest('2')));
}

#[tokio::test]
#[ignore = "PostgreSQL: run with --ignored and AIGOV_TEST_PG_ADMIN_URL"]
async fn a_rollback_or_a_gap_is_refused_and_writes_nothing() {
    let Some(url) = database().await else { return };
    let pool = pool_for(&url).await;
    accept(&pool, &bootstrap(), &accepted(1, &digest('1'), None), "ops-admin", "first").await.unwrap();
    accept(&pool, &bootstrap(), &accepted(2, &digest('2'), Some(&digest('1'))), "ops-admin", "second").await.unwrap();
    let before = transition_count(&pool).await;

    let rollback = accept(&pool, &bootstrap(), &accepted(1, &digest('1'), None), "attacker", "old file").await.unwrap_err();
    assert!(matches!(rollback, AcceptError::Refused(Refusal::Rollback)), "{rollback:?}");
    let gap = accept(&pool, &bootstrap(), &accepted(4, &digest('4'), Some(&digest('3'))), "attacker", "jump").await.unwrap_err();
    assert!(matches!(gap, AcceptError::Refused(Refusal::Gap)), "{gap:?}");

    assert_eq!(transition_count(&pool).await, before, "a refused manifest writes no transition");
    let anchor = read_anchor(&pool).await.unwrap().unwrap();
    assert_eq!(anchor.version, 2, "the anchor did not move");
}

#[tokio::test]
#[ignore = "PostgreSQL: run with --ignored and AIGOV_TEST_PG_ADMIN_URL"]
async fn the_same_manifest_again_is_unchanged_and_a_conflicting_digest_is_refused() {
    let Some(url) = database().await else { return };
    let pool = pool_for(&url).await;
    accept(&pool, &bootstrap(), &accepted(1, &digest('1'), None), "ops-admin", "first").await.unwrap();
    let before = transition_count(&pool).await;

    let again = accept(&pool, &bootstrap(), &accepted(1, &digest('1'), None), "ops-admin", "repeat").await.unwrap();
    assert_eq!(again, Transition::Unchanged);
    let conflict = accept(&pool, &bootstrap(), &accepted(1, &digest('9'), None), "ops-admin", "other").await.unwrap_err();
    assert!(matches!(conflict, AcceptError::Refused(Refusal::Conflict)), "{conflict:?}");
    assert_eq!(transition_count(&pool).await, before);
}

#[tokio::test]
#[ignore = "PostgreSQL: run with --ignored and AIGOV_TEST_PG_ADMIN_URL"]
async fn concurrent_acceptance_of_the_same_next_version_has_one_advance() {
    let Some(url) = database().await else { return };
    let pool = pool_for(&url).await;
    accept(&pool, &bootstrap(), &accepted(1, &digest('1'), None), "ops-admin", "first").await.unwrap();

    let mut handles = Vec::new();
    for i in 0..6 {
        let pool = pool.clone();
        handles.push(tokio::spawn(async move {
            accept(&pool, &bootstrap(), &accepted(2, &digest('2'), Some(&digest('1'))), "ops-admin", &format!("racer {i}")).await
        }));
    }
    let mut advanced = 0;
    let mut unchanged = 0;
    for h in handles {
        match h.await.unwrap() {
            Ok(Transition::Advanced { .. }) => advanced += 1,
            Ok(Transition::Unchanged) => unchanged += 1,
            other => panic!("unexpected: {other:?}"),
        }
    }
    assert_eq!(advanced, 1, "exactly one acceptance advances the anchor");
    assert_eq!(unchanged, 5, "the others see the anchored version and change nothing");
    let advances: i64 = sqlx::query_scalar("SELECT count(*) FROM trust_transitions WHERE kind = 'advance'").fetch_one(&pool).await.unwrap();
    assert_eq!(advances, 1);
}

#[tokio::test]
#[ignore = "PostgreSQL: run with --ignored and AIGOV_TEST_PG_ADMIN_URL"]
async fn the_database_refuses_to_lower_the_anchor_or_change_the_record() {
    let Some(url) = database().await else { return };
    let pool = pool_for(&url).await;
    accept(&pool, &bootstrap(), &accepted(1, &digest('1'), None), "ops-admin", "first").await.unwrap();
    accept(&pool, &bootstrap(), &accepted(2, &digest('2'), Some(&digest('1'))), "ops-admin", "second").await.unwrap();

    let lower = sqlx::query("UPDATE trust_anchor SET version = 1 WHERE singleton = 1").execute(&pool).await;
    assert!(lower.is_err(), "lowering the anchor outside a reset is refused by the database");
    assert!(sqlx::query("DELETE FROM trust_anchor").execute(&pool).await.is_err());
    assert!(sqlx::query("UPDATE trust_transitions SET reason = 'edited'").execute(&pool).await.is_err());
    assert!(sqlx::query("DELETE FROM trust_transitions").execute(&pool).await.is_err());
    assert!(sqlx::query("TRUNCATE trust_transitions").execute(&pool).await.is_err());
    // The anchor is unchanged by all of the above.
    assert_eq!(read_anchor(&pool).await.unwrap().unwrap().version, 2);
}
