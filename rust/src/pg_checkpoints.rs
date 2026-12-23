//! Signed checkpoints for the database-authoritative ledger (Phase 3, closure gap 1).
//!
//! A checkpoint reads the tenant's head under the same `FOR UPDATE` lock that serialises appends (`pg_ledger::append`), so it
//! commits to exactly the head it reads. It is signed with the operator's checkpoint key inside that transaction: if signing
//! fails, the transaction rolls back and nothing is recorded.
//!
//! Independent anchoring is enforced at the append gate when it is required: once `interval` events are unwitnessed, no further
//! event is appended until a checkpoint is witnessed (fail closed). The caller supplies the set of witnessed checkpoint digests,
//! and must build it only from receipts that verified (`witness::verify_receipts`); the gate itself never reads receipts.
//!
//! Trust model, stated plainly: a database administrator can disable triggers and rewrite rows. The checkpoint, the witness
//! receipt and the offline verifier make that visible to anyone holding a receipt. The database alone does not prevent it.

use crate::audit_store::ChainSnapshot;
use crate::crypto_trust::{payload_digest, TrustStore};
use crate::db::DbPool;
use crate::ledger_checkpoint::{
    build_payload, sign_checkpoint, verify_checkpoint_links, Checkpoint, CheckpointSigner,
};
use chrono::{DateTime, Utc};
use serde_json::Value;
use std::collections::HashSet;

const GENESIS: &str = "GENESIS";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Created {
    /// Not due yet: fewer than `interval` events since the last checkpoint.
    NotDue,
    /// A new checkpoint was signed and recorded at this sequence.
    Recorded { sequence: i64, record_count: i64 },
}

/// The head, read under the tenant's head lock.
async fn head_locked(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &str,
) -> Result<(i64, String), String> {
    let row: Option<(i64, String)> =
        sqlx::query_as("SELECT seq, head_hash FROM ledger_heads WHERE tenant_id = $1 FOR UPDATE")
            .bind(tenant)
            .fetch_optional(&mut **tx)
            .await
            .map_err(|e| e.to_string())?;
    Ok(row.unwrap_or((0, GENESIS.to_string())))
}

/// Record a signed checkpoint at the current head, if `interval` events have accumulated since the last one. `interval` of zero
/// disables checkpoints. Runs in one transaction; a failure at any step leaves nothing recorded.
pub async fn checkpoint_if_due(
    pool: &DbPool,
    tenant: &str,
    interval: u64,
    signer: &CheckpointSigner<'_>,
) -> Result<Created, String> {
    if interval == 0 {
        return Ok(Created::NotDue);
    }
    let mut tx = pool.begin().await.map_err(|e| e.to_string())?;
    let (count, head) = head_locked(&mut tx, tenant).await?;
    let last: Option<(i64, i64, String)> = sqlx::query_as(
        "SELECT sequence, record_count, checkpoint_json FROM ledger_checkpoints WHERE tenant_id = $1 ORDER BY sequence DESC LIMIT 1",
    )
    .bind(tenant)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| e.to_string())?;
    let last_count = last.as_ref().map(|l| l.1).unwrap_or(0);
    if (count - last_count) < interval as i64 {
        tx.commit().await.map_err(|e| e.to_string())?;
        return Ok(Created::NotDue);
    }
    let (sequence, prev_payload) = match &last {
        None => (0_i64, None),
        Some((seq, _, json)) => {
            let v: Value = serde_json::from_str(json).map_err(|e| e.to_string())?;
            (seq + 1, Some(v["payload"].clone()))
        }
    };
    let snapshot = ChainSnapshot {
        record_count: count as u64,
        head_hash: head.clone(),
        record_hashes: vec![],
    };
    let payload = build_payload(tenant, sequence as u64, prev_payload.as_ref(), &snapshot)?;
    // Signing is inside the transaction: a refusal here rolls back, and no checkpoint is recorded without a signature.
    let envelope = sign_checkpoint(&payload, signer)?;
    let checkpoint = Checkpoint { envelope, payload };
    let json = serde_json::json!({"envelope": checkpoint.envelope, "payload": checkpoint.payload})
        .to_string();
    sqlx::query("INSERT INTO ledger_checkpoints (tenant_id, sequence, record_count, chain_head, checkpoint_json) VALUES ($1, $2, $3, $4, $5)")
        .bind(tenant)
        .bind(sequence)
        .bind(count)
        .bind(&head)
        .bind(&json)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
    tx.commit().await.map_err(|e| e.to_string())?;
    Ok(Created::Recorded {
        sequence,
        record_count: count,
    })
}

/// The append gate for independent anchoring. Refuses to append while `interval` or more events are unwitnessed. Call it before
/// `pg_ledger::append`. With `interval` of zero it always allows, so an unconfigured deployment is unchanged.
pub async fn append_gate(
    pool: &DbPool,
    tenant: &str,
    interval: u64,
    witnessed: &HashSet<String>,
) -> Result<(), String> {
    if interval == 0 {
        return Ok(());
    }
    let (count, _) = {
        let row: Option<(i64, String)> =
            sqlx::query_as("SELECT seq, head_hash FROM ledger_heads WHERE tenant_id = $1")
                .bind(tenant)
                .fetch_optional(pool)
                .await
                .map_err(|e| e.to_string())?;
        row.unwrap_or((0, GENESIS.to_string()))
    };
    let rows: Vec<(i64, String)> = sqlx::query_as("SELECT record_count, checkpoint_json FROM ledger_checkpoints WHERE tenant_id = $1 ORDER BY sequence")
        .bind(tenant)
        .fetch_all(pool)
        .await
        .map_err(|e| e.to_string())?;
    let mut last_witnessed: i64 = 0;
    for (record_count, json) in rows {
        let v: Value = serde_json::from_str(&json).map_err(|e| e.to_string())?;
        let digest = payload_digest(&v["payload"]).map_err(|e| e.reason.as_str().to_string())?;
        if witnessed.contains(&digest) {
            last_witnessed = last_witnessed.max(record_count);
        }
    }
    if count - last_witnessed >= interval as i64 {
        return Err(format!(
            "independent anchoring required: {} events are unwitnessed (interval {}); the latest checkpoint must be witnessed before appending (fail closed)",
            count - last_witnessed,
            interval
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbVerdict {
    pub checkpoints: usize,
    pub last_record_count: i64,
    pub ledger_records: i64,
}

/// Verify the tenant's checkpoints against the database: each checkpoint's signature and links (operator trust), each committed
/// record count and head against `ledger_events`, and the ledger's own chain. No checkpoints is a valid, unchanged ledger.
pub async fn verify_db_checkpoints(
    pool: &DbPool,
    tenant: &str,
    operator_trust: &TrustStore,
    now: DateTime<Utc>,
    key_time: DateTime<Utc>,
) -> Result<DbVerdict, String> {
    crate::pg_ledger::verify_chain(pool, tenant).await?;
    let rows: Vec<(i64, i64, String, String)> = sqlx::query_as(
        "SELECT sequence, record_count, chain_head, checkpoint_json FROM ledger_checkpoints WHERE tenant_id = $1 ORDER BY sequence",
    )
    .bind(tenant)
    .fetch_all(pool)
    .await
    .map_err(|e| e.to_string())?;
    let ledger_records: i64 = sqlx::query_as::<_, (i64,)>(
        "SELECT COALESCE((SELECT seq FROM ledger_heads WHERE tenant_id = $1), 0)",
    )
    .bind(tenant)
    .fetch_one(pool)
    .await
    .map_err(|e| e.to_string())?
    .0;
    if rows.is_empty() {
        return Ok(DbVerdict {
            checkpoints: 0,
            last_record_count: 0,
            ledger_records,
        });
    }
    let mut cps = Vec::new();
    for (i, (sequence, _, _, json)) in rows.iter().enumerate() {
        let v: Value = serde_json::from_str(json).map_err(|e| e.to_string())?;
        if v["payload"]["sequence"].as_i64() != Some(*sequence) || *sequence != i as i64 {
            return Err(format!(
                "checkpoint row {sequence} does not match its payload sequence"
            ));
        }
        cps.push(Checkpoint {
            envelope: v["envelope"].clone(),
            payload: v["payload"].clone(),
        });
    }
    verify_checkpoint_links(&cps, operator_trust, now, key_time)?;
    for (sequence, record_count, chain_head, _) in &rows {
        let p = &cps[*sequence as usize].payload;
        if p["record_count"].as_i64() != Some(*record_count)
            || p["chain_head"].as_str() != Some(chain_head.as_str())
        {
            return Err(format!(
                "checkpoint {sequence}: its row disagrees with its signed payload"
            ));
        }
        if *record_count > ledger_records {
            return Err(format!(
                "checkpoint {sequence}: the ledger holds {ledger_records} records, fewer than the {record_count} committed (truncation or rollback)"
            ));
        }
        if *record_count == 0 {
            if chain_head != GENESIS {
                return Err(format!(
                    "checkpoint {sequence}: an empty ledger must commit to the genesis head"
                ));
            }
            continue;
        }
        let at: Option<(String,)> = sqlx::query_as(
            "SELECT record_hash FROM ledger_events WHERE tenant_id = $1 AND seq = $2",
        )
        .bind(tenant)
        .bind(record_count)
        .fetch_optional(pool)
        .await
        .map_err(|e| e.to_string())?;
        match at {
            Some((hash,)) if hash == *chain_head => {}
            Some(_) => return Err(format!("checkpoint {sequence}: the ledger no longer carries the committed head (rewrite)")),
            None => return Err(format!("checkpoint {sequence}: the ledger has no record at the committed position (truncation)")),
        }
    }
    let last = rows.last().map(|r| r.1).unwrap_or(0);
    Ok(DbVerdict {
        checkpoints: rows.len(),
        last_record_count: last,
        ledger_records,
    })
}
