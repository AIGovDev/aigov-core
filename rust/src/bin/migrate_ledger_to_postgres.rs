//! Explicit filesystem-to-PostgreSQL migration of one tenant's ledger. See docs/operations/multi-host-migration.md.
//!
//! Usage:
//!   AIGOV_DATABASE_URL=... migrate_ledger_to_postgres --tenant <id> --source <audit_log__id.jsonl> --manifest <path> [--dry-run]
//!   AIGOV_DATABASE_URL=... migrate_ledger_to_postgres --tenant <id> --source <audit_log__id.jsonl> --manifest <path> --retire
//!     (rollback before database-mode writes: retires the tenant from the database when the database equals the source exactly)
//!
//! Exit codes: 0 = verified (dry run), imported, or already imported; 2 = refused (the source did not verify, or the database holds
//! a different ledger for the tenant), nothing was written; 1 = configuration or infrastructure error, nothing was committed.

use aigov_audit::db;
use aigov_audit::ledger_migration::{import, read_source, retire, ImportOutcome, RetireOutcome};
use serde_json::json;
use std::path::PathBuf;

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn fail(code: i32, msg: &str) -> ! {
    eprintln!("migrate_ledger_to_postgres: {msg}");
    std::process::exit(code);
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let tenant = arg(&args, "--tenant").unwrap_or_else(|| fail(1, "--tenant is required"));
    let source =
        PathBuf::from(arg(&args, "--source").unwrap_or_else(|| fail(1, "--source is required")));
    let manifest = PathBuf::from(
        arg(&args, "--manifest").unwrap_or_else(|| fail(1, "--manifest is required")),
    );
    let dry_run = args.iter().any(|a| a == "--dry-run");
    let retiring = args.iter().any(|a| a == "--retire");

    if std::fs::canonicalize(&manifest).ok() == std::fs::canonicalize(&source).ok()
        && manifest.exists()
    {
        fail(1, "the manifest path must not be the source ledger");
    }

    let src = match read_source(&source, &tenant) {
        Ok(s) => s,
        Err(e) => fail(2, &format!("source refused: {e}. Nothing was written.")),
    };

    let outcome_name;
    let (count, head) = (src.records.len(), src.head_hash.clone());
    if retiring {
        let pool = match db::init_pool_from_env().await {
            Ok(p) => p,
            Err(e) => fail(1, &format!("database not configured: {e}")),
        };
        match retire(&pool, &src).await {
            Ok(RetireOutcome::Retired { .. }) => outcome_name = "retired".to_string(),
            Ok(RetireOutcome::AlreadyRetired) => outcome_name = "already_retired".to_string(),
            Err(e) => fail(2, &format!("retirement refused: {e}. Nothing was changed.")),
        }
    } else if dry_run {
        outcome_name = "dry_run_verified".to_string();
    } else {
        let pool = match db::init_pool_from_env().await {
            Ok(p) => p,
            Err(e) => fail(1, &format!("database not configured: {e}")),
        };
        match import(&pool, &src).await {
            Ok(ImportOutcome::Imported { .. }) => outcome_name = "imported".to_string(),
            Ok(ImportOutcome::AlreadyImported { .. }) => {
                outcome_name = "already_imported".to_string()
            }
            Err(e) => fail(
                2,
                &format!("import refused or failed: {e}. Nothing was committed."),
            ),
        }
    }

    let doc = json!({
        "schema": "aigov.ledger_migration.v1",
        "tenant": tenant,
        "source_file": src.path.file_name().map(|f| f.to_string_lossy().into_owned()),
        "source_sha256": src.sha256,
        "record_count": count,
        "head_hash": head,
        "outcome": outcome_name,
        "dry_run": dry_run,
        "completed_at_utc": chrono::Utc::now().to_rfc3339(),
    });
    if let Err(e) = std::fs::write(
        &manifest,
        serde_json::to_string_pretty(&doc).unwrap_or_default(),
    ) {
        fail(
            1,
            &format!("the ledger was {outcome_name} but the manifest could not be written: {e}"),
        );
    }
    println!("{}", serde_json::to_string(&doc).unwrap_or_default());
}
