//! Hybrid-signed evidence manifests (Phase 3, step 5).
//!
//! A manifest binds, under one hybrid signature (purpose `evidence_manifest`):
//! - the evidence items, each by name and SHA-256 of its exact bytes;
//! - the policy revisions in force, each by id, revision and digest;
//! - one ledger checkpoint, by the digest of its payload;
//! - the trust state, as the registry snapshot count and the digest of the last snapshot.
//!
//! Verification needs the evidence bytes, the checkpoint chain and the snapshot chain. It needs no database and no runtime,
//! so it is the basis of portable offline verification (step 6). The caller verifies the checkpoint and snapshot chains
//! first; this checks the manifest against them.

use crate::crypto_trust::{
    payload_digest, sign_envelope, verify_envelope_with_key_time, Reason, SignRequest, TrustStore,
};
use crate::ledger_checkpoint::{Checkpoint, CheckpointSigner, NO_PREVIOUS};
use crate::registry_snapshot::Snapshot;
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const MANIFEST_SCHEMA: &str = "aigov.evidence_manifest.v2";
pub const MANIFEST_PURPOSE: &str = "evidence_manifest";

#[derive(Debug, Clone, PartialEq)]
pub struct SignedManifest {
    pub envelope: Value,
    pub payload: Value,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn is_printable(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && s.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// Build the manifest payload. `evidence` is `(name, bytes)`; `policy_revisions` are `{policy_id, revision, digest_sha256}`.
pub fn build_manifest_payload(
    manifest_id: &str,
    evidence: &[(&str, &[u8])],
    policy_revisions: &[Value],
    checkpoint: &Checkpoint,
    snapshots: &[Snapshot],
) -> Result<Value, String> {
    if !is_printable(manifest_id) {
        return Err(
            "manifest_id must be 1 to 256 printable ASCII characters without spaces".to_string(),
        );
    }
    let mut names = std::collections::BTreeSet::new();
    let mut items = Vec::new();
    for (name, bytes) in evidence {
        if !is_printable(name) || !names.insert(*name) {
            return Err(format!(
                "evidence name {name:?} must be unique printable ASCII"
            ));
        }
        items.push(json!({"name": name, "sha256": sha256_hex(bytes)}));
    }
    let snapshot_head = match snapshots.last() {
        None => NO_PREVIOUS.to_string(),
        Some(s) => payload_digest(&s.payload).map_err(|e| e.reason.as_str().to_string())?,
    };
    Ok(json!({
        "schema": MANIFEST_SCHEMA,
        "manifest_id": manifest_id,
        "evidence": items,
        "policy_revisions": policy_revisions,
        "checkpoint": {
            "ledger_id": checkpoint.payload["ledger_id"],
            "sequence": checkpoint.payload["sequence"],
            "checkpoint_sha256": payload_digest(&checkpoint.payload).map_err(|e| e.reason.as_str().to_string())?,
        },
        "trust_state": {
            "snapshot_count": snapshots.len(),
            "snapshot_head_sha256": snapshot_head,
        },
    }))
}

/// Sign a manifest. Only a key scoped to `evidence_manifest` can sign one.
pub fn sign_manifest(payload: &Value, s: &CheckpointSigner) -> Result<SignedManifest, String> {
    let envelope = sign_envelope(&SignRequest {
        purpose: MANIFEST_PURPOSE,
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
    .map_err(|e| format!("manifest refused: {}", e.reason.as_str()))?;
    Ok(SignedManifest {
        envelope,
        payload: payload.clone(),
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestVerdict {
    pub items: usize,
    pub policy_revisions: usize,
}

/// Verify a manifest against its evidence bytes, the checkpoint chain and the snapshot chain. Fails closed.
// Each parameter is a separate security input (the artifact, its evidence, both chains, two trust roots, and the two times), so
// the argument count is deliberate. The lint is allowed here, on this one function, with that reason.
#[allow(clippy::too_many_arguments)]
pub fn verify_manifest(
    m: &SignedManifest,
    evidence: &[(&str, &[u8])],
    checkpoints: &[Checkpoint],
    snapshots: &[Snapshot],
    trust: &TrustStore,
    snapshot_trust: &TrustStore,
    now: DateTime<Utc>,
    key_time: DateTime<Utc>,
) -> Result<ManifestVerdict, String> {
    let p = &m.payload;
    if p["schema"].as_str() != Some(MANIFEST_SCHEMA) {
        return Err("unknown manifest schema".to_string());
    }
    if m.envelope["purpose"].as_str() != Some(MANIFEST_PURPOSE) {
        return Err("not signed for the evidence_manifest purpose".to_string());
    }
    let reason = verify_envelope_with_key_time(
        &m.envelope,
        p,
        trust,
        now,
        &["hybrid-v1"],
        None,
        Some(key_time),
    );
    if reason != Reason::Ok {
        return Err(reason.as_str().to_string());
    }
    // Evidence: exactly the named items, each with the hash of its bytes.
    let claimed: BTreeMap<String, String> = p["evidence"]
        .as_array()
        .ok_or("no evidence list")?
        .iter()
        .map(|i| {
            (
                i["name"].as_str().unwrap_or_default().to_string(),
                i["sha256"].as_str().unwrap_or_default().to_string(),
            )
        })
        .collect();
    let presented: BTreeMap<String, String> = evidence
        .iter()
        .map(|(n, b)| (n.to_string(), sha256_hex(b)))
        .collect();
    if claimed.len() != presented.len() {
        return Err(
            "the evidence set differs from the manifest (missing or extra item)".to_string(),
        );
    }
    for (name, digest) in &claimed {
        match presented.get(name) {
            None => return Err(format!("evidence {name} is missing")),
            Some(d) if d != digest => {
                return Err(format!(
                    "evidence {name} does not match its digest (altered)"
                ))
            }
            _ => {}
        }
    }
    // The presented checkpoint chain must verify (signatures and links) under this trust root; a matching payload digest alone is
    // not enough. An empty presentation is refused by the membership check below.
    if !checkpoints.is_empty() {
        crate::ledger_checkpoint::verify_checkpoint_links(checkpoints, trust, now, key_time)?;
    }
    // Checkpoint: the referenced checkpoint must be in the presented chain.
    let cp_ref = p["checkpoint"]["checkpoint_sha256"]
        .as_str()
        .unwrap_or_default();
    if !checkpoints
        .iter()
        .any(|c| payload_digest(&c.payload).ok().as_deref() == Some(cp_ref))
    {
        return Err("the referenced checkpoint is not in the presented chain".to_string());
    }
    // Trust state: the snapshot chain must still hold the state the manifest committed to.
    // The presented snapshot chain must verify under the administrator root: every snapshot, not only the committed head.
    if !snapshots.is_empty() {
        crate::registry_snapshot::verify_snapshot_chain(snapshots, snapshot_trust, now, key_time)?;
    }
    let count = p["trust_state"]["snapshot_count"]
        .as_u64()
        .ok_or("no snapshot count")?;
    if count > snapshots.len() as u64 {
        return Err(format!(
            "the snapshot chain holds {} snapshots, fewer than the {} the manifest committed to (rollback of the registry)",
            snapshots.len(),
            count
        ));
    }
    let head_ok = if count == 0 {
        p["trust_state"]["snapshot_head_sha256"].as_str() == Some(NO_PREVIOUS)
    } else {
        payload_digest(&snapshots[count as usize - 1].payload)
            .ok()
            .as_deref()
            == p["trust_state"]["snapshot_head_sha256"].as_str()
    };
    if !head_ok {
        return Err(
            "the snapshot chain no longer carries the committed trust state (rewrite or fork)"
                .to_string(),
        );
    }
    Ok(ManifestVerdict {
        items: claimed.len(),
        policy_revisions: p["policy_revisions"]
            .as_array()
            .map(|a| a.len())
            .unwrap_or(0),
    })
}
