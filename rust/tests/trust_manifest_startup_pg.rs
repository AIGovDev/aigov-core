//! The trust manifest's startup installation against a real PostgreSQL database (opt-in, `--ignored`). Requires AIGOV_TEST_PG_ADMIN_URL;
//! each test gets a disposable database. These tests call `install` directly: the full startup path is in `trust_manifest_boot_pg.rs`.
mod common;

use aigov_audit::db;
use aigov_audit::trust_anchor::read_anchor;
use aigov_audit::trust_manifest::{Anchor, Transition};
use aigov_audit::trust_manifest_startup::{install, Settings};
use chrono::Utc;
use common::manifest::*;
use common::manifest::sign_payload;
use sqlx::postgres::PgPoolOptions;
use std::time::Duration;

async fn pool_for(url: &str) -> sqlx::PgPool {
    let pool = PgPoolOptions::new().max_connections(4).acquire_timeout(Duration::from_secs(5)).connect(url).await.expect("connect");
    db::run_sqlx_migrations(&pool).await.expect("migrations");
    pool
}

fn settings(root: &std::path::Path, manifest: &std::path::Path, version: u64, digest: &str) -> Settings {
    Settings {
        root_path: root.display().to_string(),
        manifest_path: manifest.display().to_string(),
        bootstrap: Anchor { version, digest: digest.to_string() },
    }
}

async fn transitions(pool: &sqlx::PgPool) -> Vec<(String, i64, String)> {
    sqlx::query_as::<_, (String, i64, String)>("SELECT kind, version, digest FROM trust_transitions ORDER BY seq")
        .fetch_all(pool)
        .await
        .expect("transitions")
}

#[tokio::test]
#[ignore = "PostgreSQL: run with --ignored and AIGOV_TEST_PG_ADMIN_URL"]
async fn the_manifest_lifecycle_is_enforced_against_postgres() {
    let Some(url) = common::fresh_database_url().await else { panic!("requires AIGOV_TEST_PG_ADMIN_URL") };
    let pool = pool_for(&url).await;
    let dir = tempfile::tempdir().unwrap();
    let root = root_file(dir.path());
    let now = Utc::now();

    let v1 = good(1, None, &authorization_trust(), now);
    let v1_path = dir.path().join("v1.json");
    write_manifest(&v1_path, &v1);
    let s1 = settings(&root, &v1_path, 1, &v1.digest);

    // First start: the anchor is created from the pinned bootstrap, with its transition record.
    let first = install(&pool, &s1, now).await.expect("bootstrap");
    assert_eq!((first.version, first.transition), (1, Transition::Bootstrapped));
    assert_eq!(read_anchor(&pool).await.unwrap(), Some(Anchor { version: 1, digest: v1.digest.clone() }));

    // A restart with the same manifest changes nothing and writes no record.
    let again = install(&pool, &s1, now).await.expect("unchanged");
    assert_eq!(again.transition, Transition::Unchanged);
    assert_eq!(transitions(&pool).await.len(), 1);

    // The next version succeeds the anchored digest and advances the anchor.
    let v2 = good(2, Some(&v1.digest), &altered_authorization_trust(), now);
    let v2_path = dir.path().join("v2.json");
    write_manifest(&v2_path, &v2);
    let s2 = settings(&root, &v2_path, 1, &v1.digest);
    let advanced = install(&pool, &s2, now).await.expect("advance");
    assert_eq!(advanced.transition, Transition::Advanced { from: 1 });
    assert_eq!(read_anchor(&pool).await.unwrap(), Some(Anchor { version: 2, digest: v2.digest.clone() }));

    // Rollback: the bootstrap manifest is still on disk. The anchor is at 2, so the older file is refused and nothing is written.
    let err = install(&pool, &s1, now).await.unwrap_err();
    assert!(err.contains("MANIFEST_VERSION_ROLLBACK"), "{err}");
    assert_eq!(read_anchor(&pool).await.unwrap(), Some(Anchor { version: 2, digest: v2.digest.clone() }));

    // Conflict: version 2 with a different digest.
    let v2_other = good(2, Some(&v1.digest), &authorization_trust(), now);
    let conflict_path = dir.path().join("v2-other.json");
    write_manifest(&conflict_path, &v2_other);
    let err = install(&pool, &settings(&root, &conflict_path, 1, &v1.digest), now).await.unwrap_err();
    assert!(err.contains("MANIFEST_VERSION_CONFLICT"), "{err}");

    // Gap: database-only rollback to an older anchor is the gap case. A file two versions above the anchor is refused.
    let v4 = good(4, Some(&v2.digest), &authorization_trust(), now);
    let v4_path = dir.path().join("v4.json");
    write_manifest(&v4_path, &v4);
    let err = install(&pool, &settings(&root, &v4_path, 1, &v1.digest), now).await.unwrap_err();
    assert!(err.contains("MANIFEST_VERSION_GAP"), "{err}");

    // Nothing above was written: the record holds exactly the bootstrap and the advance.
    let recorded = transitions(&pool).await;
    assert_eq!(
        recorded,
        vec![
            ("bootstrap".to_string(), 1, v1.digest.clone()),
            ("advance".to_string(), 2, v2.digest.clone()),
        ]
    );
    assert_eq!(read_anchor(&pool).await.unwrap(), Some(Anchor { version: 2, digest: v2.digest.clone() }));
}

#[tokio::test]
#[ignore = "PostgreSQL: run with --ignored and AIGOV_TEST_PG_ADMIN_URL"]
async fn a_bootstrap_mismatch_or_an_unsigned_manifest_writes_nothing() {
    let Some(url) = common::fresh_database_url().await else { panic!("requires AIGOV_TEST_PG_ADMIN_URL") };
    let pool = pool_for(&url).await;
    let dir = tempfile::tempdir().unwrap();
    let root = root_file(dir.path());
    let now = Utc::now();

    // The operator's pinned bootstrap differs from the manifest the file holds.
    let v1 = good(1, None, &authorization_trust(), now);
    let path = dir.path().join("v1.json");
    write_manifest(&path, &v1);
    let wrong = "b".repeat(64);
    let err = install(&pool, &settings(&root, &path, 1, &wrong), now).await.unwrap_err();
    assert!(err.contains("MANIFEST_BOOTSTRAP_MISMATCH"), "{err}");
    assert_eq!(read_anchor(&pool).await.unwrap(), None);
    assert!(transitions(&pool).await.is_empty());

    // A manifest signed by a key the root does not trust is refused as a signature failure.
    let forged = sign_manifest(1, None, &authorization_trust(), (&ROGUE_ED, &ROGUE_ML), now);
    let forged_path = dir.path().join("forged.json");
    write_manifest(&forged_path, &forged);
    let err = install(&pool, &settings(&root, &forged_path, 1, &forged.digest), now).await.unwrap_err();
    assert!(err.contains("MANIFEST_SIGNATURE_INVALID"), "{err}");
    assert_eq!(read_anchor(&pool).await.unwrap(), None);
    assert!(transitions(&pool).await.is_empty());
}

#[tokio::test]
#[ignore = "PostgreSQL: run with --ignored and AIGOV_TEST_PG_ADMIN_URL"]
async fn a_manifest_without_the_identity_gateway_trust_is_refused_and_writes_nothing() {
    let Some(url) = common::fresh_database_url().await else { panic!("requires AIGOV_TEST_PG_ADMIN_URL") };
    let pool = pool_for(&url).await;
    let dir = tempfile::tempdir().unwrap();
    let root = root_file(dir.path());
    let now = Utc::now();
    // A correctly signed version 1 that omits the identity document: one manifest must install both trusts, so this is refused.
    let payload = serde_json::json!({
        "schema": "aigov.trust_manifest.v1", "version": 1, "previous_digest": null,
        "issued_at_utc": iso(now),
        "expires_at_utc": iso(now + chrono::Duration::days(30)),
        "trust": authorization_trust(),
    });
    let signed = sign_payload(payload, (&ROOT_ED, &ROOT_ML), now);
    let path = dir.path().join("no-identity.json");
    write_manifest(&path, &signed);
    let err = install(&pool, &settings(&root, &path, 1, &signed.digest), now).await.unwrap_err();
    assert!(err.contains("MANIFEST_MALFORMED"), "{err}");
    assert_eq!(read_anchor(&pool).await.unwrap(), None);
    assert!(transitions(&pool).await.is_empty());
}

#[tokio::test]
#[ignore = "PostgreSQL: run with --ignored and AIGOV_TEST_PG_ADMIN_URL"]
async fn an_unreachable_anchor_refuses_with_nothing_installed() {
    // A database that is not listening. Acquiring a connection fails, so the anchor cannot be checked and the trust is not installed.
    let pool = PgPoolOptions::new()
        .acquire_timeout(Duration::from_secs(2))
        .connect_lazy("postgres://aigov_test@127.0.0.1:1/postgres")
        .expect("lazy pool");
    let dir = tempfile::tempdir().unwrap();
    let root = root_file(dir.path());
    let now = Utc::now();
    let v1 = good(1, None, &authorization_trust(), now);
    let path = dir.path().join("v1.json");
    write_manifest(&path, &v1);
    let err = install(&pool, &settings(&root, &path, 1, &v1.digest), now).await.unwrap_err();
    assert!(err.contains("TRUST_ANCHOR_UNAVAILABLE"), "{err}");
}
