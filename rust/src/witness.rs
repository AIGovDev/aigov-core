//! Independent witness (Phase 3, closure item 4): an append-only receipt store, authenticated checkpoint submission,
//! fork and rollback detection, portable receipts, and fail-closed use.
//!
//! Roles and trust roots are kept separate:
//! - the **operator** signs checkpoints with an operator key; the witness holds only the operator's *public* trust;
//! - the **witness** signs receipts with its own key (purpose `ledger_anchor`) in a trust root that the operator does not hold;
//! - a verifier needs the witness trust root and the operator trust root, and nothing from the ledger.
//!
//! Submission is authenticated by the checkpoint's own hybrid signature, checked against the operator trust root. A checkpoint
//! that is not signed by a trusted operator key is refused. Retrieval is unauthenticated because receipts are public and verify
//! themselves.
//!
//! The store is one JSON line per receipt, written with fsync under the ledger file lock. A crash can leave one partial last
//! line. That line was never acknowledged (acknowledged lines end with a newline), so opening the store drops it. Any other
//! malformed line refuses the store: the witness never guesses at history.
//!
//! What this does not prove: that the witness itself runs where the operator cannot reach it. That is an operational
//! prerequisite (docs/operations/witness-runbook.md) and is not validated by local tests.

use crate::audit_store::LedgerFileLock;
use crate::crypto_trust::{payload_digest, verify_envelope_with_key_time, Reason, TrustStore};
use crate::ledger_anchor::{
    build_anchor_payload, sign_anchor, Anchor, ANCHOR_PURPOSE, ANCHOR_SCHEMA,
};
use crate::ledger_checkpoint::{
    verify_checkpoint_links, Checkpoint, CheckpointSigner, CHECKPOINT_PURPOSE, CHECKPOINT_SCHEMA,
    NO_PREVIOUS,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

/// One receipt, with the checkpoint it anchors. The checkpoint is kept so later submissions can be compared with it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WitnessRecord {
    pub anchor: Anchor,
    pub checkpoint_envelope: Value,
    pub checkpoint_payload: Value,
}

impl WitnessRecord {
    fn checkpoint(&self) -> Checkpoint {
        Checkpoint {
            envelope: self.checkpoint_envelope.clone(),
            payload: self.checkpoint_payload.clone(),
        }
    }

    fn checkpoint_sequence(&self) -> u64 {
        self.checkpoint_payload["sequence"]
            .as_u64()
            .unwrap_or(u64::MAX)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubmitOutcome {
    /// A new receipt was issued and durably appended.
    Issued,
    /// The submitted chain ends at the checkpoint already witnessed. The existing receipt is returned; nothing is written.
    AlreadyWitnessed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessVerdict {
    pub receipts: usize,
    pub head_checkpoint_sequence: u64,
    pub head_record_count: u64,
}

fn refuse(message: impl Into<String>) -> String {
    message.into()
}

/// The receipt store at `path`. Opening it recovers an unacknowledged partial last line and nothing else.
pub struct WitnessStore {
    path: PathBuf,
    /// True when opening dropped a partial last line left by an interrupted write.
    pub recovered_partial_line: bool,
}

/// Read a receipt store without modifying it. The runtime uses this to check the witness state; it never repairs the file (only
/// the witness host opens the store for writing). A missing file is an empty store.
pub fn read_records(path: &Path) -> Result<Vec<WitnessRecord>, String> {
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.to_string()),
    };
    // A trailing partial line is not acknowledged; it is ignored here, and the witness host will drop it on its next open.
    let complete = match text.rfind('\n') {
        Some(i) => &text[..=i],
        None => "",
    };
    complete
        .lines()
        .enumerate()
        .map(|(i, line)| {
            serde_json::from_str::<WitnessRecord>(line)
                .map_err(|e| refuse(format!("witness store line {}: {e}", i + 1)))
        })
        .collect()
}

impl WitnessStore {
    pub fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let mut recovered = false;
        if path.exists() {
            let bytes = fs::read(path).map_err(|e| e.to_string())?;
            if !bytes.is_empty() && bytes.last() != Some(&b'\n') {
                let keep = bytes
                    .iter()
                    .rposition(|b| *b == b'\n')
                    .map(|i| i + 1)
                    .unwrap_or(0);
                let file = OpenOptions::new()
                    .write(true)
                    .open(path)
                    .map_err(|e| e.to_string())?;
                file.set_len(keep as u64).map_err(|e| e.to_string())?;
                file.sync_all().map_err(|e| e.to_string())?;
                recovered = true;
            }
        }
        Ok(WitnessStore {
            path: path.to_path_buf(),
            recovered_partial_line: recovered,
        })
    }

    /// Every receipt, in order. A malformed complete line refuses the store.
    pub fn load(&self) -> Result<Vec<WitnessRecord>, String> {
        let text = match fs::read_to_string(&self.path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.to_string()),
        };
        text.lines()
            .enumerate()
            .map(|(i, line)| {
                serde_json::from_str::<WitnessRecord>(line)
                    .map_err(|e| refuse(format!("witness store line {}: {e}", i + 1)))
            })
            .collect()
    }

    fn append(&self, record: &WitnessRecord) -> Result<(), String> {
        let line = serde_json::to_string(record).map_err(|e| e.to_string())?;
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| e.to_string())?;
        f.write_all(line.as_bytes()).map_err(|e| e.to_string())?;
        f.write_all(b"\n").map_err(|e| e.to_string())?;
        f.sync_data().map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Submit an operator chain of checkpoints. The witness verifies the chain under the operator trust root, refuses any chain
    /// that forks, rolls back, or replays what it has already witnessed, and otherwise issues one receipt for the newest checkpoint.
    pub fn submit(
        &self,
        chain: &[Checkpoint],
        operator_trust: &TrustStore,
        witness: &CheckpointSigner,
        (witness_id, witnessed_at_utc): (&str, &str),
        now: DateTime<Utc>,
        key_time: DateTime<Utc>,
    ) -> Result<(SubmitOutcome, WitnessRecord), String> {
        let _lock = LedgerFileLock::acquire(self.path.to_str().ok_or("store path must be UTF-8")?)?;
        let existing = self.load()?;
        // Fail closed: never extend a store whose receipts no longer verify (for example, one altered on disk).
        if !existing.is_empty() {
            verify_receipts(&existing, witness.trust, operator_trust, now, key_time).map_err(
                |e| {
                    refuse(format!(
                        "the store does not verify, refusing to extend it: {e}"
                    ))
                },
            )?;
        }
        verify_checkpoint_links(chain, operator_trust, now, key_time)?;
        let ledger_id = chain[0].payload["ledger_id"].clone();
        if let Some(first) = existing.first() {
            if first.checkpoint_payload["ledger_id"] != ledger_id {
                return Err(refuse("the store witnesses a different ledger"));
            }
        }
        // Every receipt already issued must still be the checkpoint at its sequence in the submitted chain.
        for rec in &existing {
            let seq = rec.checkpoint_sequence() as usize;
            if chain.len() <= seq {
                return Err(refuse(format!(
                    "rollback: the submitted chain has {} checkpoints, fewer than the witnessed sequence {}",
                    chain.len(),
                    seq
                )));
            }
            if payload_digest(&chain[seq].payload).map_err(|e| e.reason.as_str().to_string())?
                != payload_digest(&rec.checkpoint_payload)
                    .map_err(|e| e.reason.as_str().to_string())?
            {
                return Err(refuse(format!("fork: the submitted chain differs from the checkpoint witnessed at sequence {seq}")));
            }
            if chain[seq].payload["record_count"].as_u64()
                < rec.checkpoint_payload["record_count"].as_u64()
            {
                return Err(refuse(format!(
                    "rollback: the record count at sequence {seq} went backwards"
                )));
            }
        }
        let newest = chain
            .last()
            .expect("verify_checkpoint_links refuses an empty chain");
        if let Some(head) = existing.last() {
            if head.checkpoint_sequence() == newest.payload["sequence"].as_u64().unwrap_or(u64::MAX)
            {
                // Same sequence and, by the loop above, the same checkpoint: already witnessed.
                return Ok((SubmitOutcome::AlreadyWitnessed, head.clone()));
            }
        }
        let prev = existing.last().map(|r| r.anchor.payload.clone());
        let anchor_sequence = existing.len() as u64;
        let payload = build_anchor_payload(
            newest,
            anchor_sequence,
            prev.as_ref(),
            witness_id,
            witnessed_at_utc,
        )?;
        let anchor = sign_anchor(&payload, witness)?;
        let record = WitnessRecord {
            anchor,
            checkpoint_envelope: newest.envelope.clone(),
            checkpoint_payload: newest.payload.clone(),
        };
        self.append(&record)?;
        Ok((SubmitOutcome::Issued, record))
    }
}

/// Verify a receipt log from its own contents: the witness signature on every receipt, the chain of receipts, the operator
/// signature on every checkpoint a receipt anchors, and that each receipt commits to exactly the checkpoint it carries.
/// Needs no ledger and no database. Fails closed.
pub fn verify_receipts(
    records: &[WitnessRecord],
    witness_trust: &TrustStore,
    operator_trust: &TrustStore,
    now: DateTime<Utc>,
    key_time: DateTime<Utc>,
) -> Result<WitnessVerdict, String> {
    if records.is_empty() {
        return Err(refuse("no receipt to verify"));
    }
    let mut previous: Option<&Value> = None;
    let mut last_cp_seq: Option<u64> = None;
    let mut last_count: u64 = 0;
    let ledger_id = records[0].checkpoint_payload["ledger_id"].clone();
    for (i, rec) in records.iter().enumerate() {
        let a = &rec.anchor;
        if a.payload["schema"].as_str() != Some(ANCHOR_SCHEMA) {
            return Err(refuse(format!("receipt {i}: unknown schema")));
        }
        if a.payload["anchor_sequence"].as_u64() != Some(i as u64) {
            return Err(refuse(format!(
                "receipt {i}: sequence is not {i} (replay or reordering)"
            )));
        }
        let expected = match previous {
            None => NO_PREVIOUS.to_string(),
            Some(p) => payload_digest(p).map_err(|e| e.reason.as_str().to_string())?,
        };
        if a.payload["previous_anchor_sha256"].as_str() != Some(expected.as_str()) {
            return Err(refuse(format!(
                "receipt {i}: does not link to the previous receipt"
            )));
        }
        if a.envelope["purpose"].as_str() != Some(ANCHOR_PURPOSE) {
            return Err(refuse(format!(
                "receipt {i}: not signed for the witness purpose"
            )));
        }
        let r = verify_envelope_with_key_time(
            &a.envelope,
            &a.payload,
            witness_trust,
            now,
            &["hybrid-v1"],
            None,
            Some(key_time),
        );
        if r != Reason::Ok {
            return Err(refuse(format!(
                "receipt {i}: witness signature: {}",
                r.as_str()
            )));
        }
        // The checkpoint the receipt carries must be operator-signed, and be exactly the one the receipt commits to.
        let cp = rec.checkpoint();
        if cp.payload["schema"].as_str() != Some(CHECKPOINT_SCHEMA)
            || cp.payload["ledger_id"] != ledger_id
        {
            return Err(refuse(format!(
                "receipt {i}: carries a checkpoint of another ledger or schema"
            )));
        }
        if cp.envelope["purpose"].as_str() != Some(CHECKPOINT_PURPOSE) {
            return Err(refuse(format!(
                "receipt {i}: checkpoint not signed for the checkpoint purpose"
            )));
        }
        let rc = verify_envelope_with_key_time(
            &cp.envelope,
            &cp.payload,
            operator_trust,
            now,
            &["hybrid-v1"],
            None,
            Some(key_time),
        );
        if rc != Reason::Ok {
            return Err(refuse(format!(
                "receipt {i}: operator signature on the checkpoint: {}",
                rc.as_str()
            )));
        }
        if payload_digest(&cp.payload).map_err(|e| e.reason.as_str().to_string())?
            != a.payload["anchored_checkpoint_sha256"]
                .as_str()
                .unwrap_or_default()
        {
            return Err(refuse(format!(
                "receipt {i}: does not commit to the checkpoint it carries"
            )));
        }
        if a.payload["record_count"] != cp.payload["record_count"]
            || a.payload["chain_head"] != cp.payload["chain_head"]
        {
            return Err(refuse(format!(
                "receipt {i}: disagrees with the checkpoint it carries"
            )));
        }
        let seq = cp.payload["sequence"]
            .as_u64()
            .ok_or_else(|| refuse(format!("receipt {i}: no checkpoint sequence")))?;
        if let Some(prev_seq) = last_cp_seq {
            if seq <= prev_seq {
                return Err(refuse(format!(
                    "receipt {i}: checkpoint sequence went backwards (rollback or replay)"
                )));
            }
        }
        let count = cp.payload["record_count"].as_u64().unwrap_or(0);
        if count < last_count {
            return Err(refuse(format!(
                "receipt {i}: witnessed record count went backwards"
            )));
        }
        last_cp_seq = Some(seq);
        last_count = count;
        previous = Some(&a.payload);
    }
    Ok(WitnessVerdict {
        receipts: records.len(),
        head_checkpoint_sequence: last_cp_seq.unwrap_or(0),
        head_record_count: last_count,
    })
}

/// Fail-closed gate: a ledger that requires independent anchoring may proceed only if the checkpoint is witnessed.
pub fn require_witnessed(
    records: &[WitnessRecord],
    checkpoint_payload: &Value,
) -> Result<(), String> {
    let digest = payload_digest(checkpoint_payload).map_err(|e| e.reason.as_str().to_string())?;
    let witnessed = records
        .iter()
        .any(|r| payload_digest(&r.checkpoint_payload).ok().as_deref() == Some(digest.as_str()));
    if witnessed {
        Ok(())
    } else {
        Err(refuse(
            "independent anchoring required: this checkpoint has no witness receipt (fail closed)",
        ))
    }
}
