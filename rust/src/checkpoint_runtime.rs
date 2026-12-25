//! Runtime wiring of signed checkpoints and independent anchoring on the PostgreSQL ledger (closure gap 1, runtime step).
//!
//! Off by default. Configured from the environment; an inconsistent or unreadable configuration refuses startup (fail closed):
//! - `AIGOV_LEDGER_CHECKPOINT_INTERVAL`: events between checkpoints. 0 or unset disables checkpoints.
//! - `AIGOV_CHECKPOINT_SEED_FILE`: the operator's checkpoint seeds (two hex lines), owner-only (mode 0600).
//! - `AIGOV_CHECKPOINT_TRUST_FILE`: the operator's trust file (public keys), which must hold the checkpoint key.
//! - `AIGOV_REQUIRE_INDEPENDENT_ANCHOR`: 1 refuses appends once the interval is exceeded without a witnessed checkpoint.
//! - `AIGOV_WITNESS_TRUST_FILE` and `AIGOV_WITNESS_RECEIPTS_FILE`: the witness trust file and its receipt store (read-only here).
//!
//! The append handler calls `before_append` (the gate, fail closed) and `after_append` (records a checkpoint when due). A failed
//! `after_append` does not undo the committed event; the gate refuses further growth until a witnessed checkpoint exists, so the
//! failure cannot be silently carried forward.

use crate::crypto_trust::payload_digest;
use crate::crypto_trust::{load_trust, TrustStore};
use crate::db::DbPool;
use crate::ledger_checkpoint::CheckpointSigner;
use crate::pg_checkpoints::{append_gate, checkpoint_if_due, Created};
use crate::witness::{read_records, verify_receipts};
use chrono::Utc;
use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

pub struct CheckpointRuntime {
    interval: u64,
    require_witness: bool,
    ed_seed: [u8; 32],
    ml_seed: [u8; 32],
    operator_trust: TrustStore,
    witness: Option<(TrustStore, PathBuf)>,
}

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

pub(crate) fn read_seed_file(path: &str) -> Result<([u8; 32], [u8; 32]), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(path)
            .map_err(|e| format!("{path}: {e}"))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            return Err(format!(
                "{path}: the checkpoint seed file must not be readable by group or others"
            ));
        }
    }
    let text = fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let mut lines = text.lines();
    let mut next = || -> Result<[u8; 32], String> {
        let bytes = hex::decode(lines.next().ok_or("seed file needs two lines")?.trim())
            .map_err(|e| format!("seed: {e}"))?;
        bytes
            .try_into()
            .map_err(|_| "each seed must be 32 bytes".to_string())
    };
    Ok((next()?, next()?))
}

fn read_trust(path: &str) -> Result<TrustStore, String> {
    let doc: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?)
            .map_err(|e| format!("{path}: {e}"))?;
    load_trust(&doc).map_err(|e| format!("{path}: {}", e.reason.as_str()))
}

impl CheckpointRuntime {
    /// `Ok(None)` when checkpoints are not configured. Any inconsistent setting is an error: startup must stop.
    pub fn from_env() -> Result<Option<Self>, String> {
        let interval: u64 = match env_nonempty("AIGOV_LEDGER_CHECKPOINT_INTERVAL") {
            None => 0,
            Some(v) => v.parse().map_err(|_| {
                "AIGOV_LEDGER_CHECKPOINT_INTERVAL must be a non-negative integer".to_string()
            })?,
        };
        let require_witness = match env_nonempty("AIGOV_REQUIRE_INDEPENDENT_ANCHOR").as_deref() {
            None | Some("0") => false,
            Some("1") => true,
            Some(_) => return Err("AIGOV_REQUIRE_INDEPENDENT_ANCHOR must be 0 or 1".to_string()),
        };
        if interval == 0 {
            if require_witness {
                return Err(
                    "AIGOV_REQUIRE_INDEPENDENT_ANCHOR=1 needs AIGOV_LEDGER_CHECKPOINT_INTERVAL > 0"
                        .to_string(),
                );
            }
            return Ok(None);
        }
        let seed_path = env_nonempty("AIGOV_CHECKPOINT_SEED_FILE")
            .ok_or("checkpoints need AIGOV_CHECKPOINT_SEED_FILE")?;
        let trust_path = env_nonempty("AIGOV_CHECKPOINT_TRUST_FILE")
            .ok_or("checkpoints need AIGOV_CHECKPOINT_TRUST_FILE")?;
        let (ed_seed, ml_seed) = read_seed_file(&seed_path)?;
        let operator_trust = read_trust(&trust_path)?;
        let witness = match (env_nonempty("AIGOV_WITNESS_TRUST_FILE"), env_nonempty("AIGOV_WITNESS_RECEIPTS_FILE")) {
            (Some(t), Some(r)) => Some((read_trust(&t)?, PathBuf::from(r))),
            (None, None) if !require_witness => None,
            _ if require_witness => return Err("independent anchoring needs AIGOV_WITNESS_TRUST_FILE and AIGOV_WITNESS_RECEIPTS_FILE".to_string()),
            _ => return Err("AIGOV_WITNESS_TRUST_FILE and AIGOV_WITNESS_RECEIPTS_FILE must be set together".to_string()),
        };
        Ok(Some(CheckpointRuntime {
            interval,
            require_witness,
            ed_seed,
            ml_seed,
            operator_trust,
            witness,
        }))
    }

    /// The digests of checkpoints a verified receipt commits to. An unreadable or unverifiable receipt store is an error, which the
    /// gate turns into a refusal: an unverifiable receipt is never treated as a witness.
    fn witnessed(&self) -> Result<HashSet<String>, String> {
        let Some((witness_trust, path)) = &self.witness else {
            return Ok(HashSet::new());
        };
        let records = read_records(path)?;
        if records.is_empty() {
            return Ok(HashSet::new());
        }
        let now = Utc::now();
        verify_receipts(&records, witness_trust, &self.operator_trust, now, now)?;
        records
            .iter()
            .map(|r| {
                payload_digest(&r.checkpoint_payload).map_err(|e| e.reason.as_str().to_string())
            })
            .collect()
    }

    /// Call before appending. Refuses (fail closed) when independent anchoring is required and the gate says so.
    pub async fn before_append(&self, pool: &DbPool, tenant: &str) -> Result<(), String> {
        if !self.require_witness {
            return Ok(());
        }
        let witnessed = self.witnessed()?;
        append_gate(pool, tenant, self.interval, &witnessed).await
    }

    /// Call after a successful append. Records a signed checkpoint when one is due.
    pub async fn after_append(&self, pool: &DbPool, tenant: &str) -> Result<Created, String> {
        let now = Utc::now();
        let stamp = now.format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let signer = CheckpointSigner {
            issuer_id: "ops",
            signer: "core-checkpointer",
            created_at_utc: &stamp,
            ed25519_seed: &self.ed_seed,
            ml_dsa_65_seed: &self.ml_seed,
            trust: &self.operator_trust,
            now,
        };
        checkpoint_if_due(pool, tenant, self.interval, &signer).await
    }
}
