//! Cryptographically verifiable historical key-registry snapshots (Phase 3, step 3).
//!
//! A registry administrator signs a snapshot of the whole trust document (purpose `registry_snapshot`) under a key held
//! by a root that is not in the registry itself. The snapshot commits to the registry by its canonical SHA-256 and links to
//! the previous snapshot. A chain of snapshots lets a verifier answer "what did the registry say at sequence N" with a
//! signed, checkable answer, instead of trusting whatever file is on disk today.
//!
//! The chain is append-only in meaning, and each step must keep the history intact:
//! - a key may not be removed once it has been registered (retirement is a revocation, not a deletion);
//! - a key's activation window, purposes and tenants may not change;
//! - a revocation or an expiry may not be undone or moved.
//!
//! What this does not do: it does not stop a party who controls the administrator root from signing a bad snapshot. It
//! does make every such change signed, ordered and visible. Anchoring the snapshot head with an independent witness (step
//! 2 mechanism) is what detects a rollback of the snapshot chain itself.

use crate::canonical_json::canonical_json_bytes;
use crate::crypto_trust::{
    load_trust, payload_digest, sign_envelope, verify_envelope_with_key_time, Reason, SignRequest,
    TrustStore,
};
use crate::ledger_checkpoint::{CheckpointSigner, NO_PREVIOUS};
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const SNAPSHOT_SCHEMA: &str = "aigov.registry_snapshot.v1";
pub const SNAPSHOT_PURPOSE: &str = "registry_snapshot";

/// One signed snapshot: the envelope, the payload it signs, and the registry document it commits to.
#[derive(Debug, Clone, PartialEq)]
pub struct Snapshot {
    pub envelope: Value,
    pub payload: Value,
    pub registry: Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotVerdict {
    pub snapshots: usize,
    pub head_sequence: u64,
}

/// SHA-256 of the canonical JSON of a registry document.
pub fn registry_digest(registry: &Value) -> String {
    let bytes = canonical_json_bytes(registry);
    let mut h = Sha256::new();
    h.update(&bytes);
    hex::encode(h.finalize())
}

fn issuer_and_key_counts(registry: &Value) -> (usize, usize) {
    let issuers = registry["issuers"].as_array().cloned().unwrap_or_default();
    let keys: usize = issuers
        .iter()
        .map(|i| i["keys"].as_array().map(|k| k.len()).unwrap_or(0))
        .sum();
    (issuers.len(), keys)
}

/// Build the payload for a snapshot of `registry`. The registry must load as a valid trust document.
pub fn build_snapshot_payload(
    registry: &Value,
    sequence: u64,
    previous: Option<&Value>,
) -> Result<Value, String> {
    load_trust(registry).map_err(|e| format!("snapshot refused: {}", e.reason.as_str()))?;
    let previous_digest = match previous {
        None => NO_PREVIOUS.to_string(),
        Some(p) => payload_digest(p).map_err(|e| e.reason.as_str().to_string())?,
    };
    let (issuers, keys) = issuer_and_key_counts(registry);
    Ok(json!({
        "schema": SNAPSHOT_SCHEMA,
        "snapshot_sequence": sequence,
        "previous_snapshot_sha256": previous_digest,
        "registry_sha256": registry_digest(registry),
        "issuer_count": issuers,
        "key_count": keys,
    }))
}

/// Sign a snapshot as the registry administrator. The administrator key must be scoped to `registry_snapshot` in the
/// administrator's own trust root, which is separate from the registry being snapshotted.
pub fn sign_snapshot(
    payload: &Value,
    registry: &Value,
    s: &CheckpointSigner,
) -> Result<Snapshot, String> {
    let envelope = sign_envelope(&SignRequest {
        purpose: SNAPSHOT_PURPOSE,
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
    .map_err(|e| format!("snapshot refused: {}", e.reason.as_str()))?;
    Ok(Snapshot {
        envelope,
        payload: payload.clone(),
        registry: registry.clone(),
    })
}

fn key_identity(issuer: &Value, key: &Value) -> String {
    format!(
        "{}|{}|{}",
        issuer["issuer_id"].as_str().unwrap_or_default(),
        key["ed25519_public_key_base64"]
            .as_str()
            .unwrap_or_default(),
        key["ml_dsa_65_public_key_base64"]
            .as_str()
            .unwrap_or_default()
    )
}

/// Keys of `prev` must all appear in `next` with unchanged windows, purposes and tenants, and an unchanged or
/// earlier-set revocation. A key may be added, never removed. Changes that would rewrite history are refused.
pub fn check_history_preserved(prev: &Value, next: &Value) -> Result<(), String> {
    let mut next_keys: std::collections::BTreeMap<String, Value> =
        std::collections::BTreeMap::new();
    for issuer in next["issuers"].as_array().into_iter().flatten() {
        for key in issuer["keys"].as_array().into_iter().flatten() {
            next_keys.insert(key_identity(issuer, key), key.clone());
        }
    }
    for issuer in prev["issuers"].as_array().into_iter().flatten() {
        for key in issuer["keys"].as_array().into_iter().flatten() {
            let id = key_identity(issuer, key);
            let Some(after) = next_keys.get(&id) else {
                return Err(format!(
                    "a key of issuer {} was removed from the registry history",
                    issuer["issuer_id"]
                ));
            };
            for field in [
                "profile",
                "purposes",
                "tenants",
                "active_from_utc",
                "active_until_utc",
            ] {
                if key.get(field) != after.get(field) {
                    return Err(format!(
                        "the {field} of a registered key changed (history rewrite)"
                    ));
                }
            }
            // A revocation, once recorded, is fixed: it may not be removed or moved.
            if key.get("revoked_at_utc") != after.get("revoked_at_utc")
                && key.get("revoked_at_utc").is_some_and(|v| !v.is_null())
            {
                return Err(
                    "a recorded revocation was changed or removed (history rewrite)".to_string(),
                );
            }
            // A key may be revoked after registration (prev null, next set): that is allowed and is not checked here.
        }
    }
    Ok(())
}

/// Verify a snapshot chain against the administrator's trust root. Fails closed: the first failing check is the error.
pub fn verify_snapshot_chain(
    snapshots: &[Snapshot],
    admin_trust: &TrustStore,
    now: DateTime<Utc>,
    key_time: DateTime<Utc>,
) -> Result<SnapshotVerdict, String> {
    if snapshots.is_empty() {
        return Err("no snapshot to verify".to_string());
    }
    let mut previous: Option<&Snapshot> = None;
    for (index, s) in snapshots.iter().enumerate() {
        let p = &s.payload;
        if p["schema"].as_str() != Some(SNAPSHOT_SCHEMA) {
            return Err(format!("snapshot {index}: unknown schema"));
        }
        if p["snapshot_sequence"].as_u64() != Some(index as u64) {
            return Err(format!(
                "snapshot {index}: sequence is not {index} (replay or reordering)"
            ));
        }
        let expected_previous = match previous {
            None => NO_PREVIOUS.to_string(),
            Some(prev) => {
                payload_digest(&prev.payload).map_err(|e| e.reason.as_str().to_string())?
            }
        };
        if p["previous_snapshot_sha256"].as_str() != Some(expected_previous.as_str()) {
            return Err(format!(
                "snapshot {index}: does not link to the previous snapshot"
            ));
        }
        if s.envelope["purpose"].as_str() != Some(SNAPSHOT_PURPOSE) {
            return Err(format!(
                "snapshot {index}: not an envelope for the registry_snapshot purpose"
            ));
        }
        let reason = verify_envelope_with_key_time(
            &s.envelope,
            p,
            admin_trust,
            now,
            &["hybrid-v1"],
            None,
            Some(key_time),
        );
        if reason != Reason::Ok {
            return Err(format!("snapshot {index}: {}", reason.as_str()));
        }
        if p["registry_sha256"].as_str() != Some(registry_digest(&s.registry).as_str()) {
            return Err(format!(
                "snapshot {index}: the registry does not match its committed digest"
            ));
        }
        let (issuers, keys) = issuer_and_key_counts(&s.registry);
        if p["issuer_count"].as_u64() != Some(issuers as u64)
            || p["key_count"].as_u64() != Some(keys as u64)
        {
            return Err(format!(
                "snapshot {index}: the registry counts do not match the commitment"
            ));
        }
        load_trust(&s.registry)
            .map_err(|e| format!("snapshot {index}: registry refused: {}", e.reason.as_str()))?;
        if let Some(prev) = previous {
            check_history_preserved(&prev.registry, &s.registry)
                .map_err(|e| format!("snapshot {index}: {e}"))?;
        }
        previous = Some(s);
    }
    Ok(SnapshotVerdict {
        snapshots: snapshots.len(),
        head_sequence: (snapshots.len() - 1) as u64,
    })
}

/// The trust store that a historical answer uses: the registry in snapshot `index`, after the chain has verified.
pub fn historical_store(snapshots: &[Snapshot], index: usize) -> Result<TrustStore, String> {
    let s = snapshots
        .get(index)
        .ok_or_else(|| format!("no snapshot {index}"))?;
    load_trust(&s.registry).map_err(|e| e.reason.as_str().to_string())
}

/// A verifier that saw `previous_len` snapshots ending in `previous_head_sha256` checks that the current chain extends
/// it. A shorter chain is a rollback of the snapshot chain; a different entry in the same place is a fork.
pub fn check_snapshot_chain_extends(
    previous_len: usize,
    previous_head_sha256: &str,
    current: &[Snapshot],
) -> Result<(), String> {
    if current.len() < previous_len {
        return Err(format!(
            "snapshot chain shrank from {previous_len} to {} (rollback of the snapshot chain)",
            current.len()
        ));
    }
    if previous_len > 0 {
        let at = payload_digest(&current[previous_len - 1].payload)
            .map_err(|e| e.reason.as_str().to_string())?;
        if at != previous_head_sha256 {
            return Err(
                "snapshot chain diverges from the snapshots seen before (rewrite or fork)"
                    .to_string(),
            );
        }
    }
    Ok(())
}
