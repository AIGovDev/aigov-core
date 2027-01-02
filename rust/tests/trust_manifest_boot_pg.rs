//! Full Core startup with the trust manifest, against a real PostgreSQL database (opt-in, `--ignored`). Requires AIGOV_TEST_PG_ADMIN_URL.
//!
//! `build_app_state` initializes process-wide state (for example the API key map), so one process can start Core once. Each startup
//! therefore runs in a child process: this binary, re-run with `child_boot_scenario`, with the scenario's environment set on the child
//! only. The child writes its outcome to a file. Every refusal must leave the freshness anchor where it was.
mod common;

use aigov_audit::db;
use aigov_audit::trust_anchor::read_anchor;
use aigov_audit::trust_manifest::Anchor;
use aigov_audit::trust_manifest_startup::{install, Settings, MANIFEST_FILE_ENV, RETIRED_TRUST_FILE_ENV};
use chrono::Utc;
use common::manifest::{
    altered_authorization_trust, authorization_trust, good, root_file, sign_manifest, write_manifest, write_seed_file, ROGUE_ED,
    ROGUE_ML,
};
use common::{base_policy, created_at, prod_env, sign_v1, write_bundle};
use sqlx::postgres::PgPoolOptions;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The child: starts Core once and records the outcome. Does nothing unless the parent set `AIGOV_BOOT_RESULT`.
#[tokio::test]
#[ignore = "child process of startup_enforces_the_manifest_and_refuses_every_bypass; not run on its own"]
async fn child_boot_scenario() {
    let Ok(result_path) = std::env::var("AIGOV_BOOT_RESULT") else { return };
    let outcome = match aigov_audit::build_app_state().await {
        Ok(state) => format!("OK approval={}", state.approval_authority.is_some()),
        Err(e) => format!("ERR {e}"),
    };
    std::fs::write(result_path, outcome).expect("write the child's outcome");
}

/// The environment a Core start needs, set on the parent process and inherited by each child. Scenarios override single variables.
fn set_base_env(dir: &Path, database_url: &str, root: &Path, manifest: &Path, digest: &str) {
    let mut doc = base_policy();
    sign_v1(&mut doc, "ci", created_at(), None);
    std::fs::create_dir_all(dir.join("policy")).unwrap();
    std::fs::create_dir_all(dir.join("ledger")).unwrap();
    let bundle = write_bundle(&dir.join("policy"), &doc);
    prod_env(&dir.join("ledger"), Some(&bundle));
    let seeds = dir.join("core.seeds");
    write_seed_file(&seeds);
    std::env::set_var("AIGOV_DATABASE_URL", database_url);
    std::env::set_var("AIGOV_AUTO_MIGRATE", "true");
    std::env::set_var("AIGOV_LEDGER_BACKEND", "postgres");
    std::env::set_var("AIGOV_DB_DURABILITY", "single_node");
    std::env::set_var("AIGOV_HUMAN_BINDINGS_JSON", "[]");
    std::env::set_var("AIGOV_AUTHORIZATION_TTL_SECONDS", "60");
    std::env::set_var("AIGOV_AUTHORIZATION_SEED_FILE", &seeds);
    std::env::set_var("AIGOV_TRUST_ROOT_FILE", root);
    std::env::set_var(MANIFEST_FILE_ENV, manifest);
    std::env::set_var("AIGOV_TRUST_BOOTSTRAP_VERSION", "1");
    std::env::set_var("AIGOV_TRUST_BOOTSTRAP_DIGEST", digest);
    std::env::remove_var(RETIRED_TRUST_FILE_ENV);
}

/// Start Core in a child process with `overrides` applied on top of the inherited environment. `Some` sets, `None` removes.
fn boot(dir: &Path, name: &str, overrides: &[(&str, Option<PathBuf>)]) -> String {
    let result = dir.join(format!("outcome-{name}.txt"));
    let _ = std::fs::remove_file(&result);
    let mut cmd = Command::new(std::env::current_exe().expect("test binary"));
    cmd.args(["--ignored", "--exact", "child_boot_scenario", "--nocapture", "--test-threads=1"]).env("AIGOV_BOOT_RESULT", &result);
    for (key, value) in overrides {
        match value {
            Some(path) => cmd.env(key, path),
            None => cmd.env_remove(key),
        };
    }
    let status = cmd.status().expect("run the child");
    assert!(status.success(), "child {name} exited with {status}");
    std::fs::read_to_string(&result).unwrap_or_else(|e| panic!("child {name} wrote no outcome: {e}"))
}

async fn anchor(url: &str) -> Option<Anchor> {
    let pool = PgPoolOptions::new().max_connections(1).connect(url).await.expect("connect");
    db::run_sqlx_migrations(&pool).await.expect("migrations");
    read_anchor(&pool).await.expect("read anchor")
}

#[tokio::test]
#[ignore = "PostgreSQL: run with --ignored and AIGOV_TEST_PG_ADMIN_URL"]
async fn startup_enforces_the_manifest_and_refuses_every_bypass() {
    let Some(url) = common::fresh_database_url().await else { panic!("requires AIGOV_TEST_PG_ADMIN_URL") };
    let dir = tempfile::tempdir().unwrap();
    let root = root_file(dir.path());
    let now = Utc::now();

    let v1 = good(1, None, &authorization_trust(), now);
    let v1_path = dir.path().join("v1.json");
    write_manifest(&v1_path, &v1);
    set_base_env(dir.path(), &url, &root, &v1_path, &v1.digest);

    // 1. A valid manifest: startup installs it, anchors it, and starts with the approval authority configured.
    let outcome = boot(dir.path(), "valid", &[]);
    assert_eq!(outcome, "OK approval=true", "a valid manifest must start Core");
    assert_eq!(anchor(&url).await, Some(Anchor { version: 1, digest: v1.digest.clone() }));

    // 2. The retired direct trust file refuses startup, even alongside a valid manifest.
    let retired = dir.path().join("authorization-trust.json");
    std::fs::write(&retired, "{}").unwrap();
    let outcome = boot(dir.path(), "retired", &[(RETIRED_TRUST_FILE_ENV, Some(retired))]);
    assert!(outcome.starts_with("ERR") && outcome.contains("retired"), "{outcome}");

    // 2b. The retired direct identity-gateway file refuses startup too: the identity trust comes only from the manifest.
    let retired_identity = dir.path().join("identity-gateway-trust.json");
    std::fs::write(&retired_identity, "{}").unwrap();
    let outcome = boot(dir.path(), "retired-identity", &[("AIGOV_IDENTITY_GATEWAY_TRUST_FILE", Some(retired_identity))]);
    assert!(outcome.starts_with("ERR") && outcome.contains("AIGOV_IDENTITY_GATEWAY_TRUST_FILE"), "{outcome}");

    // 3. Authorization is configured but the manifest path is missing: startup is refused, not run without trust.
    let outcome = boot(dir.path(), "missing-manifest", &[(MANIFEST_FILE_ENV, None)]);
    assert!(outcome.starts_with("ERR") && outcome.contains(MANIFEST_FILE_ENV), "{outcome}");

    // 4. The database moves on: an accepted manifest advances the anchor to version 2.
    let pool = PgPoolOptions::new().max_connections(1).connect(&url).await.expect("connect");
    db::run_sqlx_migrations(&pool).await.expect("migrations");
    let v2 = good(2, Some(&v1.digest), &altered_authorization_trust(), now);
    let v2_path = dir.path().join("v2.json");
    write_manifest(&v2_path, &v2);
    let settings = Settings {
        root_path: root.display().to_string(),
        manifest_path: v2_path.display().to_string(),
        bootstrap: Anchor { version: 1, digest: v1.digest.clone() },
    };
    install(&pool, &settings, now).await.expect("advance the anchor to version 2");
    drop(pool);
    let anchored_v2 = Some(Anchor { version: 2, digest: v2.digest.clone() });
    assert_eq!(anchor(&url).await, anchored_v2);

    // 5. The older manifest file (still at version 1) is a rollback under the anchor: refused, and the anchor does not move.
    let outcome = boot(dir.path(), "rollback", &[]);
    assert!(outcome.starts_with("ERR") && outcome.contains("MANIFEST_VERSION_ROLLBACK"), "{outcome}");
    assert_eq!(anchor(&url).await, anchored_v2);

    // 6. A version 3 signed by a key the root does not trust is a signature failure: refused, and the anchor does not move.
    let forged = sign_manifest(3, Some(&v2.digest), &authorization_trust(), (&ROGUE_ED, &ROGUE_ML), now);
    let forged_path = dir.path().join("forged.json");
    write_manifest(&forged_path, &forged);
    let outcome = boot(dir.path(), "forged", &[(MANIFEST_FILE_ENV, Some(forged_path))]);
    assert!(outcome.starts_with("ERR") && outcome.contains("MANIFEST_SIGNATURE_INVALID"), "{outcome}");
    assert_eq!(anchor(&url).await, anchored_v2);

    // 7. The anchored manifest again: startup is accepted and changes nothing.
    let outcome = boot(dir.path(), "restart", &[(MANIFEST_FILE_ENV, Some(v2_path))]);
    assert_eq!(outcome, "OK approval=true", "the anchored manifest must start Core: {outcome}");
    assert_eq!(anchor(&url).await, anchored_v2);
}
