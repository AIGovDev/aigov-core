//! Explicit migration of one tenant's filesystem ledger into the database ledger.
//!
//! The source is read strictly and never written. Nothing is imported unless the whole source chain verifies; a partial last record,
//! a broken hash, a duplicate event id, or an approval consumed twice in the source all refuse the migration. The import is one
//! transaction for the tenant: it either records every record with its original sequence number, hashes, and event JSON, or it
//! records nothing. The database must already hold nothing for the tenant, or exactly this ledger (then the import is a no-op).
//!
//! Migration is an operator action (docs/operations/multi-host-migration.md). It is not automatic, and it never runs against
//! customer data without the owner's approval.

use crate::audit_store::StoredRecord;
use crate::db::DbPool;
use crate::pg_ledger::{record_hash, GENESIS};
use crate::schema::EvidenceEvent;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceRecord {
    pub seq: i64,
    pub prev_hash: String,
    pub record_hash: String,
    pub event_json: String,
    pub event_id: String,
    pub event_type: String,
    pub run_id: String,
    /// The approval this record consumed (a consequential call that names one).
    pub consumes_approval: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceLedger {
    pub path: PathBuf,
    pub tenant: String,
    /// sha256 of the source file's bytes, as read.
    pub sha256: String,
    pub records: Vec<SourceRecord>,
    pub head_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportOutcome {
    /// The records were imported in this transaction.
    Imported { count: usize, head_hash: String },
    /// The database already holds exactly this ledger for the tenant. Nothing was written.
    AlreadyImported { count: usize, head_hash: String },
}

/// Read and verify a source ledger strictly. The file is opened for reading only.
pub fn read_source(path: &Path, tenant: &str) -> Result<SourceLedger, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("cannot read source ledger: {e}"))?;
    let sha256 = hex::encode(Sha256::digest(&bytes));
    if bytes.is_empty() {
        return Ok(SourceLedger {
            path: path.to_path_buf(),
            tenant: tenant.to_string(),
            sha256,
            records: Vec::new(),
            head_hash: GENESIS.to_string(),
        });
    }
    if !bytes.ends_with(b"\n") {
        return Err("source ledger ends with a partial record; refusing to import it".to_string());
    }
    let text =
        std::str::from_utf8(&bytes).map_err(|e| format!("source ledger is not UTF-8: {e}"))?;

    let mut records = Vec::new();
    let mut prev = GENESIS.to_string();
    let mut seen_event_ids = std::collections::HashSet::new();
    let mut seen_approvals = std::collections::HashSet::new();
    for (i, line) in text.lines().enumerate() {
        let line_no = i + 1;
        let stored: StoredRecord = serde_json::from_str(line)
            .map_err(|e| format!("line {line_no}: not a ledger record: {e}"))?;
        if stored.prev_hash != prev {
            return Err(format!(
                "line {line_no}: chain break (prev_hash does not match the previous record)"
            ));
        }
        if record_hash(&stored.prev_hash, &stored.event_json) != stored.record_hash {
            return Err(format!(
                "line {line_no}: record hash does not match its content"
            ));
        }
        let event: EvidenceEvent = serde_json::from_str(&stored.event_json)
            .map_err(|e| format!("line {line_no}: record is not an evidence event: {e}"))?;
        if !seen_event_ids.insert(event.event_id.clone()) {
            return Err(format!(
                "line {line_no}: duplicate event_id {}",
                event.event_id
            ));
        }
        let consumes_approval = if event.event_type == "consequential_tool_call" {
            event
                .payload
                .get("approval_event_id")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
        } else {
            None
        };
        if let Some(approval) = &consumes_approval {
            if !seen_approvals.insert(approval.clone()) {
                return Err(format!(
                    "line {line_no}: approval {approval} is consumed by more than one record in the source; the source itself authorized twice"
                ));
            }
        }
        prev = stored.record_hash.clone();
        records.push(SourceRecord {
            seq: records.len() as i64 + 1,
            prev_hash: stored.prev_hash,
            record_hash: stored.record_hash,
            event_json: stored.event_json,
            event_id: event.event_id,
            event_type: event.event_type,
            run_id: event.run_id,
            consumes_approval,
        });
    }
    Ok(SourceLedger {
        path: path.to_path_buf(),
        tenant: tenant.to_string(),
        sha256,
        head_hash: prev,
        records,
    })
}

/// The number of records the fault-injection build may import before it fails (test only; absent in the release build).
#[cfg(feature = "fault-injection")]
fn fail_after() -> Option<usize> {
    std::env::var("AIGOV_TEST_MIGRATION_FAIL_AFTER")
        .ok()
        .and_then(|v| v.trim().parse().ok())
}

#[cfg(not(feature = "fault-injection"))]
fn fail_after() -> Option<usize> {
    None
}

/// Import one verified source into the database. One transaction for the tenant.
pub async fn import(pool: &DbPool, src: &SourceLedger) -> Result<ImportOutcome, String> {
    crate::db::verify_sqlx_migrations_complete(pool).await?;
    if crate::pg_ledger::cutover_state(pool, &src.tenant)
        .await?
        .as_deref()
        == Some("retired")
    {
        return Err(format!(
            "tenant {} was retired from the database ledger; re-migrating it is refused. Use a new tenant id, or restore a backup.",
            src.tenant
        ));
    }
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| format!("database unavailable: {e}"))?;

    sqlx::query("INSERT INTO ledger_heads (tenant_id, seq, head_hash) VALUES ($1, 0, $2) ON CONFLICT (tenant_id) DO NOTHING")
        .bind(&src.tenant)
        .bind(GENESIS)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
    // The tenant's tail is locked for the whole import: a Core writing this tenant waits, and cannot interleave.
    let (head_seq, head_hash): (i64, String) =
        sqlx::query_as("SELECT seq, head_hash FROM ledger_heads WHERE tenant_id = $1 FOR UPDATE")
            .bind(&src.tenant)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;

    if head_seq != 0 {
        // The database already has records for this tenant. Only the identical ledger is accepted, and then nothing is written.
        let rows: Vec<(i64, String, String, String)> = sqlx::query_as(
            "SELECT seq, prev_hash, record_hash, event_json FROM ledger_events WHERE tenant_id = $1 ORDER BY seq",
        )
        .bind(&src.tenant)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        let same = rows.len() == src.records.len()
            && head_hash == src.head_hash
            && rows.iter().zip(&src.records).all(|(row, rec)| {
                row.0 == rec.seq
                    && row.1 == rec.prev_hash
                    && row.2 == rec.record_hash
                    && row.3 == rec.event_json
            });
        if same {
            return Ok(ImportOutcome::AlreadyImported {
                count: src.records.len(),
                head_hash: src.head_hash.clone(),
            });
        }
        return Err(format!(
            "the database already holds a different ledger for tenant {} ({} records, head {}); refusing to import over it",
            src.tenant, head_seq, head_hash
        ));
    }

    let limit = fail_after();
    for (done, rec) in src.records.iter().enumerate() {
        if limit == Some(done) {
            return Err(format!("injected failure after {done} records (test only)"));
        }
        sqlx::query(
            "INSERT INTO ledger_events (tenant_id, seq, event_id, prev_hash, record_hash, event_json, event_type, run_id, request_digest, principal_id) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, '', '')",
        )
        .bind(&src.tenant)
        .bind(rec.seq)
        .bind(&rec.event_id)
        .bind(&rec.prev_hash)
        .bind(&rec.record_hash)
        .bind(&rec.event_json)
        .bind(&rec.event_type)
        .bind(&rec.run_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("insert of record {} failed: {e}", rec.seq))?;
        if let Some(approval) = &rec.consumes_approval {
            sqlx::query("INSERT INTO approval_consumptions (tenant_id, approval_event_id, consumed_by_seq) VALUES ($1, $2, $3)")
                .bind(&src.tenant)
                .bind(approval)
                .bind(rec.seq)
                .execute(&mut *tx)
                .await
                .map_err(|e| format!("approval consumption for record {} failed: {e}", rec.seq))?;
        }
    }
    sqlx::query(
        "UPDATE ledger_heads SET seq = $2, head_hash = $3, updated_at = now() WHERE tenant_id = $1",
    )
    .bind(&src.tenant)
    .bind(src.records.len() as i64)
    .bind(&src.head_hash)
    .execute(&mut *tx)
    .await
    .map_err(|e| e.to_string())?;

    // Independent check inside the transaction: the rows as the database now holds them must equal the source, record by record.
    let rows: Vec<(i64, String, String, String)> = sqlx::query_as(
        "SELECT seq, prev_hash, record_hash, event_json FROM ledger_events WHERE tenant_id = $1 ORDER BY seq",
    )
    .bind(&src.tenant)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| e.to_string())?;
    let matches = rows.len() == src.records.len()
        && rows.iter().zip(&src.records).all(|(row, rec)| {
            row.0 == rec.seq
                && row.1 == rec.prev_hash
                && row.2 == rec.record_hash
                && row.3 == rec.event_json
        });
    if !matches {
        return Err("the imported rows do not match the source; nothing was committed".to_string());
    }
    sqlx::query(
        "INSERT INTO tenant_cutover_log (tenant_id, seq, state, reason) \
         VALUES ($1, (SELECT COALESCE(MAX(seq), 0) + 1 FROM tenant_cutover_log WHERE tenant_id = $1), 'database', 'migrated from the filesystem ledger')",
    )
    .bind(&src.tenant)
    .execute(&mut *tx)
    .await
    .map_err(|e| e.to_string())?;
    tx.commit()
        .await
        .map_err(|e| format!("commit failed; nothing was imported: {e}"))?;
    Ok(ImportOutcome::Imported {
        count: src.records.len(),
        head_hash: src.head_hash.clone(),
    })
}

/// What retiring a tenant from the database did, or would do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RetireOutcome {
    /// The tenant is now retired: the database copy equals the source, and the fence is recorded.
    Retired { count: usize, head_hash: String },
    /// Already retired. Nothing was written.
    AlreadyRetired,
}

/// Retire a tenant from the database back to the filesystem. Allowed only when the database holds exactly the source ledger: no
/// database-mode write has happened since the import (a write would be evidence that the filesystem does not have, so the reverse
/// migration is refused and the recovery is the backup). The check and the fence are one transaction under the tenant's head lock,
/// so a write that is in flight either lands first (and the retirement refuses) or waits (and is refused by the fence).
pub async fn retire(pool: &DbPool, src: &SourceLedger) -> Result<RetireOutcome, String> {
    crate::db::verify_sqlx_migrations_complete(pool).await?;
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| format!("database unavailable: {e}"))?;
    sqlx::query("INSERT INTO ledger_heads (tenant_id, seq, head_hash) VALUES ($1, 0, $2) ON CONFLICT (tenant_id) DO NOTHING")
        .bind(&src.tenant)
        .bind(GENESIS)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
    let (head_seq, head_hash): (i64, String) =
        sqlx::query_as("SELECT seq, head_hash FROM ledger_heads WHERE tenant_id = $1 FOR UPDATE")
            .bind(&src.tenant)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
    let latest: Option<(String,)> = sqlx::query_as(
        "SELECT state FROM tenant_cutover_log WHERE tenant_id = $1 ORDER BY seq DESC LIMIT 1",
    )
    .bind(&src.tenant)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| e.to_string())?;
    if latest.as_ref().map(|r| r.0.as_str()) == Some("retired") {
        return Ok(RetireOutcome::AlreadyRetired);
    }
    if head_seq != src.records.len() as i64 {
        return Err(format!(
            "the database holds {head_seq} records for tenant {} and the source has {}: database-mode writes exist, so the reverse migration is refused. Recover from a backup taken before the migration.",
            src.tenant,
            src.records.len()
        ));
    }
    if head_hash != src.head_hash {
        return Err(
            "the database head does not match the source head; refusing to retire".to_string(),
        );
    }
    let rows: Vec<(i64, String, String, String)> = sqlx::query_as(
        "SELECT seq, prev_hash, record_hash, event_json FROM ledger_events WHERE tenant_id = $1 ORDER BY seq",
    )
    .bind(&src.tenant)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| e.to_string())?;
    let same = rows.len() == src.records.len()
        && rows.iter().zip(&src.records).all(|(row, rec)| {
            row.0 == rec.seq
                && row.1 == rec.prev_hash
                && row.2 == rec.record_hash
                && row.3 == rec.event_json
        });
    if !same {
        return Err(
            "the database rows do not equal the source ledger; refusing to retire".to_string(),
        );
    }
    sqlx::query(
        "INSERT INTO tenant_cutover_log (tenant_id, seq, state, reason)          VALUES ($1, (SELECT COALESCE(MAX(seq), 0) + 1 FROM tenant_cutover_log WHERE tenant_id = $1), 'retired', 'rollback before database-mode writes')",
    )
    .bind(&src.tenant)
    .execute(&mut *tx)
    .await
    .map_err(|e| e.to_string())?;
    tx.commit()
        .await
        .map_err(|e| format!("commit failed; nothing was retired: {e}"))?;
    Ok(RetireOutcome::Retired {
        count: src.records.len(),
        head_hash: src.head_hash.clone(),
    })
}
