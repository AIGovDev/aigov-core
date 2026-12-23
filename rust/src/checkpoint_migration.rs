//! Backward-compatible checkpoint migration of an existing ledger (Phase 3, step 8).
//!
//! An existing ledger predates checkpoints. Migration does not change it: the ledger file is only read, its records are
//! never rewritten, and the ledger format and `verify_chain` are unchanged. Migration writes one signed **genesis
//! checkpoint** at the ledger's current head, and the caller anchors it with the witness. After migration the ledger can
//! grow and the checkpoint chain extends from the genesis checkpoint, so every earlier record stays covered.
//!
//! Legacy evidence (for example, existing hybrid audit exports) is not re-signed. A manifest can reference it as an evidence
//! item by its exact bytes, and its own existing verifier still applies to it.
//!
//! This is distinct from `ledger_migration`, which imports a file ledger into the database.

use crate::audit_store::chain_snapshot;
use crate::ledger_checkpoint::{
    build_payload, sign_checkpoint, verify_checkpoint_links, Checkpoint, CheckpointSigner,
};
use chrono::{DateTime, Utc};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationReport {
    pub genesis_record_count: u64,
    pub genesis_chain_head: String,
}

/// Write the genesis checkpoint for an existing ledger. Refuses if a checkpoint chain already exists, if the ledger's own
/// chain is broken, or if the new checkpoint does not verify before it is returned.
pub fn migrate_ledger(
    ledger_path: &str,
    ledger_id: &str,
    existing: &[Checkpoint],
    operator: &CheckpointSigner,
    now: DateTime<Utc>,
) -> Result<(Checkpoint, MigrationReport), String> {
    if !existing.is_empty() {
        return Err(
            "migration refused: a checkpoint chain already exists for this ledger".to_string(),
        );
    }
    // The ledger chain must be intact before its head is committed to. This also refuses a corrupted ledger.
    let snapshot = chain_snapshot(ledger_path)?;
    let payload = build_payload(ledger_id, 0, None, &snapshot)?;
    let envelope = sign_checkpoint(&payload, operator)?;
    let checkpoint = Checkpoint { envelope, payload };
    // The new checkpoint must verify before it is handed out, under the operator's trust.
    verify_checkpoint_links(std::slice::from_ref(&checkpoint), operator.trust, now, now)?;
    Ok((
        checkpoint,
        MigrationReport {
            genesis_record_count: snapshot.record_count,
            genesis_chain_head: snapshot.head_hash,
        },
    ))
}
