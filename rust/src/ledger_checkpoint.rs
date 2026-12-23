//! Hybrid-signed ledger checkpoints (Phase 3).
//!
//! A checkpoint commits to a ledger's hash chain at one point: the record count and the chain head, plus the digest of
//! the previous checkpoint. The checkpoint is a trust-layer envelope (`aigov.signed.v2`, purpose `ledger_checkpoint`),
//! so both Ed25519 and ML-DSA-65 must verify and the key must be valid at the verifier's trusted key time.
//!
//! What a checkpoint detects, given the ledger and the checkpoint chain:
//! - **Truncation / rollback**: the ledger holds fewer records than the checkpoint commits to.
//! - **Rewrite**: the record at the checkpointed position no longer carries the checkpointed head.
//! - **Replay and reordering**: sequence numbers must run 0, 1, 2, ... and link to the previous checkpoint's digest.
//! - **Fork**: two checkpoints for the same ledger and sequence that commit to different state (see `check_no_fork`).
//!
//! What it does not detect by itself: a complete replacement of the ledger and its checkpoints by someone who controls
//! the signing keys or the storage. Independent anchoring (Phase 3, anchor PR) is required for that.

use crate::audit_store::{chain_snapshot, genesis_hash, ChainSnapshot};
use crate::crypto_trust::{
    key_for_envelope, payload_digest, public_keys_for_seeds, sign_envelope,
    verify_envelope_with_key_time, Reason, SignRequest, TrustStore,
};
use chrono::{DateTime, Utc};
use serde_json::{json, Value};

pub const CHECKPOINT_SCHEMA: &str = "aigov.ledger_checkpoint.v2";
pub const CHECKPOINT_PURPOSE: &str = "ledger_checkpoint";
/// The `previous_checkpoint_sha256` of the first checkpoint in a chain.
pub const NO_PREVIOUS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Build the payload a checkpoint signs. `previous` is the previous checkpoint's payload, or `None` for sequence 0.
pub fn build_payload(
    ledger_id: &str,
    sequence: u64,
    previous: Option<&Value>,
    snapshot: &ChainSnapshot,
) -> Result<Value, String> {
    if ledger_id.is_empty()
        || ledger_id.len() > 256
        || !ledger_id.bytes().all(|b| (0x21..=0x7e).contains(&b))
    {
        return Err(
            "ledger_id must be 1 to 256 printable ASCII characters without spaces".to_string(),
        );
    }
    let previous_digest = match previous {
        None => NO_PREVIOUS.to_string(),
        Some(p) => payload_digest(p).map_err(|e| e.reason.as_str().to_string())?,
    };
    Ok(json!({
        "schema": CHECKPOINT_SCHEMA,
        "ledger_id": ledger_id,
        "sequence": sequence,
        "record_count": snapshot.record_count,
        "chain_head": snapshot.head_hash,
        "previous_checkpoint_sha256": previous_digest,
    }))
}

/// Signing material for one checkpoint.
pub struct CheckpointSigner<'a> {
    pub issuer_id: &'a str,
    pub signer: &'a str,
    pub created_at_utc: &'a str,
    pub ed25519_seed: &'a [u8; 32],
    pub ml_dsa_65_seed: &'a [u8; 32],
    pub trust: &'a TrustStore,
    pub now: DateTime<Utc>,
}

/// Sign a checkpoint payload as a hybrid trust-layer envelope. Refuses unless the key is registered for
/// `ledger_checkpoint` and valid at signing time, and the envelope verifies before it is returned.
pub fn sign_checkpoint(payload: &Value, s: &CheckpointSigner) -> Result<Value, String> {
    sign_envelope(&SignRequest {
        purpose: CHECKPOINT_PURPOSE,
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
    .map_err(|e| format!("checkpoint refused: {}", e.reason.as_str()))
}

/// The public keys for a seed pair, as registry entries would carry them.
pub fn public_keys_of(
    ed25519_seed: &[u8; 32],
    ml_dsa_65_seed: &[u8; 32],
) -> Result<(Vec<u8>, Vec<u8>), String> {
    public_keys_for_seeds(ed25519_seed, ml_dsa_65_seed).map_err(|e| e.reason.as_str().to_string())
}

/// One checkpoint in a chain: its envelope and its payload.
#[derive(Debug, Clone)]
pub struct Checkpoint {
    pub envelope: Value,
    pub payload: Value,
}

/// The outcome of verifying a checkpoint chain against a ledger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainVerdict {
    pub checkpoints: usize,
    pub last_sequence: u64,
    pub last_record_count: u64,
    pub ledger_record_count: u64,
}

fn refuse(message: impl Into<String>) -> String {
    message.into()
}

/// Verify a checkpoint chain against a ledger. Fails closed: the first failing check is the error.
/// `key_time` is the trusted time a key must have been valid at; it must come from an independent source, never from the
/// checkpoint's own `created_at_utc`.
/// The structure and signatures of a checkpoint chain, with no ledger: schema, ledger identity, sequence, the link to the
/// previous checkpoint, monotone record counts, purpose, both signatures, and the key at the key time. Returns the last
/// committed record count and the ledger identifier. Used on its own for offline verification (no ledger present).
pub fn verify_checkpoint_links(
    checkpoints: &[Checkpoint],
    trust: &TrustStore,
    now: DateTime<Utc>,
    key_time: DateTime<Utc>,
) -> Result<(u64, String), String> {
    if checkpoints.is_empty() {
        return Err(refuse("no checkpoint to verify"));
    }
    let ledger_id = checkpoints[0].payload["ledger_id"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let mut previous: Option<&Value> = None;
    let mut last_count: u64 = 0;
    for (index, cp) in checkpoints.iter().enumerate() {
        let p = &cp.payload;
        if p["schema"].as_str() != Some(CHECKPOINT_SCHEMA) {
            return Err(refuse(format!("checkpoint {index}: unknown schema")));
        }
        if p["ledger_id"].as_str() != Some(ledger_id.as_str()) {
            return Err(refuse(format!(
                "checkpoint {index}: names a different ledger"
            )));
        }
        if p["sequence"].as_u64() != Some(index as u64) {
            return Err(refuse(format!(
                "checkpoint {index}: sequence is not {index} (replay or reordering)"
            )));
        }
        let expected_previous = match previous {
            None => NO_PREVIOUS.to_string(),
            Some(prev) => payload_digest(prev).map_err(|e| e.reason.as_str().to_string())?,
        };
        if p["previous_checkpoint_sha256"].as_str() != Some(expected_previous.as_str()) {
            return Err(refuse(format!(
                "checkpoint {index}: does not link to the previous checkpoint"
            )));
        }
        let record_count = p["record_count"]
            .as_u64()
            .ok_or_else(|| refuse(format!("checkpoint {index}: no record count")))?;
        if record_count < last_count {
            return Err(refuse(format!(
                "checkpoint {index}: record count went backwards"
            )));
        }
        if cp.envelope["purpose"].as_str() != Some(CHECKPOINT_PURPOSE) {
            return Err(refuse(format!(
                "checkpoint {index}: not an envelope for the ledger_checkpoint purpose"
            )));
        }
        let reason = verify_envelope_with_key_time(
            &cp.envelope,
            p,
            trust,
            now,
            &["hybrid-v1"],
            None,
            Some(key_time),
        );
        if reason != Reason::Ok {
            return Err(refuse(format!("checkpoint {index}: {}", reason.as_str())));
        }
        if key_for_envelope(trust, &cp.envelope).is_none() {
            return Err(refuse(format!(
                "checkpoint {index}: signing key is not in the registry"
            )));
        }
        last_count = record_count;
        previous = Some(p);
    }
    Ok((last_count, ledger_id))
}

/// Verify a checkpoint chain against a ledger. The structure and signatures come from `verify_checkpoint_links`; this adds
/// the ledger checks. Fails closed: the first failing check is the error.
/// `key_time` is the trusted time a key must have been valid at; it must come from an independent source, never from the
/// checkpoint's own `created_at_utc`.
pub fn verify_checkpoint_chain(
    log_path: &str,
    checkpoints: &[Checkpoint],
    trust: &TrustStore,
    now: DateTime<Utc>,
    key_time: DateTime<Utc>,
) -> Result<ChainVerdict, String> {
    let snapshot = chain_snapshot(log_path)?;
    let verdict = verify_checkpoint_chain_against(
        checkpoints,
        &snapshot.record_hashes,
        trust,
        now,
        key_time,
    )?;
    Ok(verdict)
}

/// The checkpoint chain on the ledger's record hashes, in file order (see `verify_anchor_chain_against`).
pub fn verify_checkpoint_chain_against(
    checkpoints: &[Checkpoint],
    record_hashes: &[String],
    trust: &TrustStore,
    now: DateTime<Utc>,
    key_time: DateTime<Utc>,
) -> Result<ChainVerdict, String> {
    let (last_count, _) = verify_checkpoint_links(checkpoints, trust, now, key_time)?;
    let ledger_record_count = record_hashes.len() as u64;
    for (index, cp) in checkpoints.iter().enumerate() {
        let p = &cp.payload;
        let record_count = p["record_count"].as_u64().unwrap_or_default();
        // The ledger must still hold the state this checkpoint committed to.
        if record_count > ledger_record_count {
            return Err(refuse(format!(
                "checkpoint {index}: the ledger holds {} records, fewer than the {} committed (truncation or rollback)",
                ledger_record_count, record_count
            )));
        }
        let head_ok = if record_count == 0 {
            p["chain_head"].as_str() == Some(genesis_hash())
        } else {
            record_hashes
                .get(record_count as usize - 1)
                .map(String::as_str)
                == p["chain_head"].as_str()
        };
        if !head_ok {
            return Err(refuse(format!(
                "checkpoint {index}: the chain no longer carries the committed head (rewrite)"
            )));
        }
    }
    Ok(ChainVerdict {
        checkpoints: checkpoints.len(),
        last_sequence: (checkpoints.len() - 1) as u64,
        last_record_count: last_count,
        ledger_record_count,
    })
}

/// Fork detection between two checkpoint chains for the same ledger: the same sequence must commit to the same payload.
pub fn check_no_fork(a: &[Checkpoint], b: &[Checkpoint]) -> Result<(), String> {
    for (i, (x, y)) in a.iter().zip(b.iter()).enumerate() {
        if x.payload["ledger_id"] != y.payload["ledger_id"] {
            return Ok(());
        }
        if payload_digest(&x.payload).ok() != payload_digest(&y.payload).ok() {
            return Err(format!(
                "fork: the two chains commit differently at sequence {i}"
            ));
        }
    }
    Ok(())
}
