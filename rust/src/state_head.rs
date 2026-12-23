//! Witnessed state heads (Phase 3, step 4): detection of simultaneous rollback of the ledger and the registry snapshot chain.
//!
//! A witness signs a **state head** at intervals. A state head commits to the ledger's record count and chain head, and
//! to the snapshot count and the digest of the last snapshot. Because the witness keeps every head it signs, an
//! administrator who rolls back the ledger and the snapshot chain together, and re-signs everything consistently, cannot
//! erase the earlier witnessed state. A verifier that checks the witnessed heads against the present ledger and snapshots
//! detects the rollback, a truncation, a rewrite of either, or a replay of an older head.
//!
//! Trust assumptions are the same as for checkpoint anchoring (`docs/security/LEDGER_ANCHORING_THREAT_MODEL.md`): the
//! witness log must be held outside the administrator's control. The signature uses the witness purpose
//! `ledger_anchor`; a state head therefore cannot be signed by the operator or administrator keys.

use crate::audit_store::chain_snapshot;
use crate::crypto_trust::{payload_digest, verify_envelope_with_key_time, Reason, TrustStore};
use crate::ledger_anchor::{is_canonical_utc, sign_anchor, Anchor, ANCHOR_PURPOSE};
use crate::ledger_checkpoint::{CheckpointSigner, NO_PREVIOUS};
use crate::registry_snapshot::Snapshot;
use chrono::{DateTime, Utc};
use serde_json::{json, Value};

pub const STATE_HEAD_SCHEMA: &str = "aigov.state_head.v1";

fn is_printable_identifier(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && s.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// The snapshot head as a digest: the last snapshot's payload digest, or `NO_PREVIOUS` for an empty chain.
fn snapshot_head_digest(snapshots: &[Snapshot]) -> Result<String, String> {
    match snapshots.last() {
        None => Ok(NO_PREVIOUS.to_string()),
        Some(s) => payload_digest(&s.payload).map_err(|e| e.reason.as_str().to_string()),
    }
}

/// Build the payload a witness signs for the present ledger and snapshot chain.
#[allow(clippy::too_many_arguments)]
pub fn build_state_head_payload(
    ledger_path: &str,
    ledger_id: &str,
    snapshots: &[Snapshot],
    sequence: u64,
    previous: Option<&Value>,
    witness_id: &str,
    witnessed_at_utc: &str,
) -> Result<Value, String> {
    if !is_printable_identifier(ledger_id) || !is_printable_identifier(witness_id) {
        return Err(
            "ledger_id and witness_id must be 1 to 256 printable ASCII characters without spaces"
                .to_string(),
        );
    }
    if !is_canonical_utc(witnessed_at_utc) {
        return Err("witnessed_at_utc must be canonical UTC YYYY-MM-DDTHH:MM:SSZ".to_string());
    }
    let ledger = chain_snapshot(ledger_path)?;
    let previous_digest = match previous {
        None => NO_PREVIOUS.to_string(),
        Some(p) => payload_digest(p).map_err(|e| e.reason.as_str().to_string())?,
    };
    Ok(json!({
        "schema": STATE_HEAD_SCHEMA,
        "state_sequence": sequence,
        "previous_state_head_sha256": previous_digest,
        "ledger_id": ledger_id,
        "ledger_record_count": ledger.record_count,
        "ledger_chain_head": ledger.head_hash,
        "snapshot_count": snapshots.len(),
        "snapshot_head_sha256": snapshot_head_digest(snapshots)?,
        "witness_id": witness_id,
        "witnessed_at_utc": witnessed_at_utc,
    }))
}

/// Sign a state head as the witness. Only a key scoped to `ledger_anchor` can sign one.
pub fn sign_state_head(payload: &Value, witness: &CheckpointSigner) -> Result<Anchor, String> {
    sign_anchor(payload, witness)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateVerdict {
    pub states: usize,
    pub witnessed_ledger_records: u64,
    pub witnessed_snapshots: u64,
}

/// Verify witnessed state heads against the present ledger and snapshot chain. The caller must have verified the snapshot
/// chain (`registry_snapshot::verify_snapshot_chain`) and the ledger's checkpoints; this checks the witnessed heads against
/// both. Fails closed: the first failing check is the error.
pub fn verify_state_heads(
    heads: &[Anchor],
    ledger_path: &str,
    snapshots: &[Snapshot],
    witness_trust: &TrustStore,
    snapshot_trust: &TrustStore,
    now: DateTime<Utc>,
    key_time: DateTime<Utc>,
) -> Result<StateVerdict, String> {
    let ledger = chain_snapshot(ledger_path)?;
    verify_state_heads_against(
        heads,
        &ledger.record_hashes,
        snapshots,
        witness_trust,
        snapshot_trust,
        now,
        key_time,
    )
}

/// The state-head check on the ledger's record hashes, in file order (see `verify_anchor_chain_against`).
pub fn verify_state_heads_against(
    heads: &[Anchor],
    record_hashes: &[String],
    snapshots: &[Snapshot],
    witness_trust: &TrustStore,
    snapshot_trust: &TrustStore,
    now: DateTime<Utc>,
    key_time: DateTime<Utc>,
) -> Result<StateVerdict, String> {
    // The presented snapshot chain must verify under the administrator root before the witnessed snapshot is compared with it.
    if !snapshots.is_empty() {
        crate::registry_snapshot::verify_snapshot_chain(snapshots, snapshot_trust, now, key_time)?;
    }
    if heads.is_empty() {
        return Err("no state head to verify".to_string());
    }
    let ledger_record_count = record_hashes.len() as u64;
    let mut previous: Option<&Value> = None;
    let mut last_ledger: u64 = 0;
    let mut last_snapshots: u64 = 0;
    for (index, h) in heads.iter().enumerate() {
        let p = &h.payload;
        if p["schema"].as_str() != Some(STATE_HEAD_SCHEMA) {
            return Err(format!("state head {index}: unknown schema"));
        }
        if p["state_sequence"].as_u64() != Some(index as u64) {
            return Err(format!(
                "state head {index}: sequence is not {index} (replay or reordering)"
            ));
        }
        let expected_previous = match previous {
            None => NO_PREVIOUS.to_string(),
            Some(prev) => payload_digest(prev).map_err(|e| e.reason.as_str().to_string())?,
        };
        if p["previous_state_head_sha256"].as_str() != Some(expected_previous.as_str()) {
            return Err(format!(
                "state head {index}: does not link to the previous state head"
            ));
        }
        if h.envelope["purpose"].as_str() != Some(ANCHOR_PURPOSE) {
            return Err(format!(
                "state head {index}: not signed for the witness purpose"
            ));
        }
        let reason = verify_envelope_with_key_time(
            &h.envelope,
            p,
            witness_trust,
            now,
            &["hybrid-v1"],
            None,
            Some(key_time),
        );
        if reason != Reason::Ok {
            return Err(format!("state head {index}: {}", reason.as_str()));
        }
        let ledger_count = p["ledger_record_count"]
            .as_u64()
            .ok_or_else(|| format!("state head {index}: no ledger record count"))?;
        let snapshot_count = p["snapshot_count"]
            .as_u64()
            .ok_or_else(|| format!("state head {index}: no snapshot count"))?;
        if ledger_count < last_ledger || snapshot_count < last_snapshots {
            return Err(format!(
                "state head {index}: a witnessed count went backwards"
            ));
        }
        // The ledger must still hold the witnessed head at the witnessed position.
        if ledger_count > ledger_record_count {
            return Err(format!(
                "state head {index}: the ledger holds {} records, fewer than the {} witnessed (rollback of the ledger)",
                ledger_record_count, ledger_count
            ));
        }
        let ledger_ok = if ledger_count == 0 {
            p["ledger_chain_head"].as_str() == Some(crate::audit_store::genesis_hash())
        } else {
            record_hashes
                .get(ledger_count as usize - 1)
                .map(String::as_str)
                == p["ledger_chain_head"].as_str()
        };
        if !ledger_ok {
            return Err(format!(
                "state head {index}: the ledger no longer carries the witnessed head (rewrite)"
            ));
        }
        // The snapshot chain must still hold the witnessed snapshot at the witnessed position.
        if snapshot_count > snapshots.len() as u64 {
            return Err(format!(
                "state head {index}: the snapshot chain holds {} snapshots, fewer than the {} witnessed (rollback of the registry)",
                snapshots.len(),
                snapshot_count
            ));
        }
        let snapshot_ok = if snapshot_count == 0 {
            p["snapshot_head_sha256"].as_str() == Some(NO_PREVIOUS)
        } else {
            let at = snapshots[snapshot_count as usize - 1].payload.clone();
            payload_digest(&at).ok().as_deref() == p["snapshot_head_sha256"].as_str()
        };
        if !snapshot_ok {
            return Err(format!("state head {index}: the snapshot chain no longer carries the witnessed snapshot (rewrite or fork)"));
        }
        last_ledger = ledger_count;
        last_snapshots = snapshot_count;
        previous = Some(p);
    }
    Ok(StateVerdict {
        states: heads.len(),
        witnessed_ledger_records: last_ledger,
        witnessed_snapshots: last_snapshots,
    })
}
