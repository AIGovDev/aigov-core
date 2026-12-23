//! Independent checkpoint anchoring (Phase 3, step 2).
//!
//! A **witness** signs an anchor for each ledger checkpoint. The anchor records the checkpoint's commitment (record count,
//! chain head) and links to the previous anchor, under the `ledger_anchor` purpose. The witness log is kept by a party
//! that is not the ledger administrator, so an anchor the administrator cannot rewrite preserves an earlier state.
//!
//! What the verifier checks, given the ledger, the presented checkpoints, and the anchor log:
//! - each anchor verifies under the witness key at the verifier's key time, links to the previous anchor, and the
//!   anchor sequence runs 0, 1, 2, ...;
//! - each anchored checkpoint is present in the presented chain and agrees with its anchor;
//! - the ledger still holds each anchored record count and head. This refuses a rollback in which the ledger and its
//!   checkpoints were rolled back together, because the anchor keeps the longer state.
//! - `check_witness_log_extends` ensures a witness log extends the log a verifier saw before, so the log itself cannot
//!   be silently truncated or forked.
//!
//! Trust assumption, stated plainly: the anchor is only independent if the witness log is held in a place and under
//! credentials the ledger administrator does not control. This module does not enforce that; it provides the
//! mechanism. A local file is a prototype and is not independent anchoring. Independence is not claimed until a witness
//! is deployed separately and validated (see docs/security/LEDGER_ANCHORING_THREAT_MODEL.md).

use crate::audit_store::chain_snapshot;
use crate::crypto_trust::{
    payload_digest, sign_envelope, verify_envelope_with_key_time, Reason, SignRequest, TrustStore,
};
use crate::ledger_checkpoint::{Checkpoint, CheckpointSigner, NO_PREVIOUS};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;

pub const ANCHOR_SCHEMA: &str = "aigov.ledger_anchor.v1";
pub const ANCHOR_PURPOSE: &str = "ledger_anchor";

/// One signed anchor: the envelope and the payload it signs.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Anchor {
    pub envelope: Value,
    pub payload: Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorVerdict {
    pub anchors: usize,
    pub anchored_record_count: u64,
    pub ledger_record_count: u64,
}

fn is_printable_identifier(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && s.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// Canonical UTC `YYYY-MM-DDTHH:MM:SSZ` with ASCII digits, the only timestamp form the trust layer accepts.
pub fn is_canonical_utc(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 20
        && b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b'T'
        && b[13] == b':'
        && b[16] == b':'
        && b[19] == b'Z'
        && b.iter().enumerate().all(|(i, c)| matches!(i, 4 | 7 | 10 | 13 | 16 | 19) || c.is_ascii_digit())
        // chrono accepts a leap second (:60); the trust layer refuses it, so it is refused here too.
        && &s[17..19] != "60"
        && s.parse::<DateTime<Utc>>().is_ok()
}

/// Build the payload a witness signs for one checkpoint. `previous` is the previous anchor's payload, or `None` for 0.
pub fn build_anchor_payload(
    checkpoint: &Checkpoint,
    anchor_sequence: u64,
    previous: Option<&Value>,
    witness_id: &str,
    witnessed_at_utc: &str,
) -> Result<Value, String> {
    if !is_printable_identifier(witness_id) {
        return Err(
            "witness_id must be 1 to 256 printable ASCII characters without spaces".to_string(),
        );
    }
    if !is_canonical_utc(witnessed_at_utc) {
        return Err("witnessed_at_utc must be canonical UTC YYYY-MM-DDTHH:MM:SSZ".to_string());
    }
    let cp = &checkpoint.payload;
    let previous_digest = match previous {
        None => NO_PREVIOUS.to_string(),
        Some(p) => payload_digest(p).map_err(|e| e.reason.as_str().to_string())?,
    };
    Ok(json!({
        "schema": ANCHOR_SCHEMA,
        "ledger_id": cp["ledger_id"],
        "anchor_sequence": anchor_sequence,
        "anchored_checkpoint_sha256": payload_digest(cp).map_err(|e| e.reason.as_str().to_string())?,
        "record_count": cp["record_count"],
        "chain_head": cp["chain_head"],
        "previous_anchor_sha256": previous_digest,
        "witness_id": witness_id,
        "witnessed_at_utc": witnessed_at_utc,
    }))
}

/// Sign an anchor payload as the witness. Refuses unless the witness key is scoped to `ledger_anchor` and valid at signing
/// time, and the envelope verifies before it is returned.
pub fn sign_anchor(payload: &Value, s: &CheckpointSigner) -> Result<Anchor, String> {
    let envelope = sign_envelope(&SignRequest {
        purpose: ANCHOR_PURPOSE,
        issuer_id: s.issuer_id,
        signer: s.signer,
        created_at_utc: s.created_at_utc,
        expires_at_utc: None,
        payload,
        ed25519_seed: s.ed25519_seed,
        ml_dsa_65_seed: s.ml_dsa_65_seed,
        trust: s.trust,
        now: s.now,
        profile: "hybrid-v1",
        policy_bundle_digest: None,
    })
    .map_err(|e| format!("anchor refused: {}", e.reason.as_str()))?;
    Ok(Anchor {
        envelope,
        payload: payload.clone(),
    })
}

/// Verify an anchor chain against a ledger and the presented checkpoints. The caller verifies the checkpoint chain
/// itself (`ledger_checkpoint::verify_checkpoint_chain`); this function checks that the anchors agree with it and with
/// the ledger. Fails closed: the first failing check is the error.
pub fn verify_anchor_chain(
    log_path: &str,
    anchors: &[Anchor],
    checkpoints: &[Checkpoint],
    checkpoint_trust: &TrustStore,
    trust: &TrustStore,
    now: DateTime<Utc>,
    key_time: DateTime<Utc>,
) -> Result<AnchorVerdict, String> {
    let snapshot = chain_snapshot(log_path)?;
    verify_anchor_chain_against(
        anchors,
        checkpoints,
        &snapshot.record_hashes,
        checkpoint_trust,
        trust,
        now,
        key_time,
    )
}

/// The anchor check on the ledger's record hashes, in file order. Shared vectors use this form, so the Python reference and
/// the Rust verifier check the same inputs without a ledger file.
pub fn verify_anchor_chain_against(
    anchors: &[Anchor],
    checkpoints: &[Checkpoint],
    record_hashes: &[String],
    checkpoint_trust: &TrustStore,
    trust: &TrustStore,
    now: DateTime<Utc>,
    key_time: DateTime<Utc>,
) -> Result<AnchorVerdict, String> {
    if anchors.is_empty() {
        return Err("no anchor to verify".to_string());
    }
    // The anchored checkpoints must verify (signatures and links) under the checkpoint trust root. The witness trust root cannot
    // stand in for it: it holds the witness key, not the operator's.
    if !checkpoints.is_empty() {
        crate::ledger_checkpoint::verify_checkpoint_links(
            checkpoints,
            checkpoint_trust,
            now,
            key_time,
        )?;
    }
    let ledger_record_count = record_hashes.len() as u64;
    let ledger_id = anchors[0].payload["ledger_id"].clone();
    let mut previous: Option<&Value> = None;
    let mut last_count: u64 = 0;
    for (index, a) in anchors.iter().enumerate() {
        let p = &a.payload;
        if p["schema"].as_str() != Some(ANCHOR_SCHEMA) {
            return Err(format!("anchor {index}: unknown schema"));
        }
        if p["ledger_id"] != ledger_id {
            return Err(format!("anchor {index}: names a different ledger"));
        }
        if p["anchor_sequence"].as_u64() != Some(index as u64) {
            return Err(format!(
                "anchor {index}: sequence is not {index} (replay or reordering)"
            ));
        }
        let expected_previous = match previous {
            None => NO_PREVIOUS.to_string(),
            Some(prev) => payload_digest(prev).map_err(|e| e.reason.as_str().to_string())?,
        };
        if p["previous_anchor_sha256"].as_str() != Some(expected_previous.as_str()) {
            return Err(format!(
                "anchor {index}: does not link to the previous anchor"
            ));
        }
        if a.envelope["purpose"].as_str() != Some(ANCHOR_PURPOSE) {
            return Err(format!(
                "anchor {index}: not an envelope for the ledger_anchor purpose"
            ));
        }
        let reason = verify_envelope_with_key_time(
            &a.envelope,
            p,
            trust,
            now,
            &["hybrid-v1"],
            None,
            Some(key_time),
        );
        if reason != Reason::Ok {
            return Err(format!("anchor {index}: {}", reason.as_str()));
        }
        let record_count = p["record_count"]
            .as_u64()
            .ok_or_else(|| format!("anchor {index}: no record count"))?;
        if record_count < last_count {
            return Err(format!("anchor {index}: record count went backwards"));
        }
        // The anchored checkpoint must still be presented, and must agree with its anchor.
        let anchored = p["anchored_checkpoint_sha256"].as_str().unwrap_or_default();
        let cp = checkpoints
            .iter()
            .find(|c| payload_digest(&c.payload).ok().as_deref() == Some(anchored))
            .ok_or_else(|| {
                format!("anchor {index}: the anchored checkpoint is missing from the presented chain (rollback of checkpoints)")
            })?;
        if cp.payload["record_count"] != p["record_count"]
            || cp.payload["chain_head"] != p["chain_head"]
        {
            return Err(format!(
                "anchor {index}: the anchored checkpoint disagrees with its anchor"
            ));
        }
        // The ledger must still hold the anchored state.
        if record_count > ledger_record_count {
            return Err(format!(
                "anchor {index}: the ledger holds {} records, fewer than the {} anchored (truncation or rollback)",
                ledger_record_count, record_count
            ));
        }
        let head_ok = if record_count == 0 {
            p["chain_head"].as_str() == Some(crate::audit_store::genesis_hash())
        } else {
            record_hashes
                .get(record_count as usize - 1)
                .map(String::as_str)
                == p["chain_head"].as_str()
        };
        if !head_ok {
            return Err(format!(
                "anchor {index}: the ledger no longer carries the anchored head (rewrite)"
            ));
        }
        last_count = record_count;
        previous = Some(p);
    }
    Ok(AnchorVerdict {
        anchors: anchors.len(),
        anchored_record_count: last_count,
        ledger_record_count,
    })
}

/// Read a witness log. A missing file is an empty log. A malformed line fails closed.
pub fn read_anchor_log(path: &Path) -> Result<Vec<Anchor>, String> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.to_string()),
    };
    let mut out = Vec::new();
    for (i, line) in BufReader::new(file).lines().enumerate() {
        let line = line.map_err(|e| e.to_string())?;
        let a: Anchor =
            serde_json::from_str(&line).map_err(|e| format!("witness log line {}: {e}", i + 1))?;
        out.push(a);
    }
    Ok(out)
}

/// Append one anchor to the witness log. Refuses unless it extends the log exactly: the sequence and the previous digest
/// must match the current end. Single writer assumed; the witness is the only process that appends.
pub fn append_anchor(path: &Path, anchor: &Anchor) -> Result<(), String> {
    let existing = read_anchor_log(path)?;
    let expected_sequence = existing.len() as u64;
    if anchor.payload["anchor_sequence"].as_u64() != Some(expected_sequence) {
        return Err(format!(
            "witness log refuses sequence: expected {expected_sequence}"
        ));
    }
    let expected_previous = match existing.last() {
        None => NO_PREVIOUS.to_string(),
        Some(last) => payload_digest(&last.payload).map_err(|e| e.reason.as_str().to_string())?,
    };
    if anchor.payload["previous_anchor_sha256"].as_str() != Some(expected_previous.as_str()) {
        return Err("witness log refuses an anchor that does not extend its end".to_string());
    }
    let line = serde_json::to_string(anchor).map_err(|e| e.to_string())?;
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| e.to_string())?;
    f.write_all(line.as_bytes()).map_err(|e| e.to_string())?;
    f.write_all(b"\n").map_err(|e| e.to_string())?;
    f.sync_data().map_err(|e| e.to_string())?;
    Ok(())
}

/// A verifier that saw a witness log of `previous_len` anchors ending in `previous_head_sha256` checks that the current
/// log extends it. A shorter log is a rollback of the witness log; a different entry at the same place is a fork.
pub fn check_witness_log_extends(
    previous_len: usize,
    previous_head_sha256: &str,
    current: &[Anchor],
) -> Result<(), String> {
    if current.len() < previous_len {
        return Err(format!(
            "witness log shrank from {previous_len} to {} anchors (rollback of the anchor log)",
            current.len()
        ));
    }
    if previous_len > 0 {
        let at = payload_digest(&current[previous_len - 1].payload)
            .map_err(|e| e.reason.as_str().to_string())?;
        if at != previous_head_sha256 {
            return Err(
                "witness log diverges from the anchors seen before (rewrite or fork)".to_string(),
            );
        }
    }
    Ok(())
}
