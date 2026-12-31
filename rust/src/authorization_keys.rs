//! Dedicated authorization signing keys for Core (W2).
//!
//! Core signs three kinds of artifact: execution authorizations, authorization revocations and approval revocations. Each has its own
//! purpose in the trust layer, and each is signed by its own key pair. A compromised key therefore authorizes only its own purpose.
//! The keys never leave Core. The Compliance Engine holds none of them.
//!
//! Configuration (both optional; set together, or not at all):
//! - `AIGOV_AUTHORIZATION_SEED_FILE`: six hex lines, owner-only (mode 0600): the Ed25519 and ML-DSA-65 seeds of the three purposes,
//!   in the order of [`PURPOSES`], each pair on consecutive lines (ed25519, ml-dsa).
//! - `AIGOV_AUTHORIZATION_TRUST_FILE`: the public trust document (`aigov.crypto_trust.v3`). It must list, for each purpose, an issuer
//!   [`issuer_for`] whose key record is for that purpose only.
//!
//! Fail closed: a set-but-inconsistent configuration refuses startup. A seed that equals a checkpoint seed is refused, so the two
//! signing roles cannot share a key. Startup runs a self-test: each purpose signs a probe and the probe verifies against the trust file.
//! Key rotation: add a new record (new seed, validity window starting at the rotation time) and retire the old one by `active_until` or
//! `revoked_at`. Historical artifacts keep verifying under the key that was valid at their own time (verifier-supplied key time).

use crate::authorization_hybrid::Signed;
use crate::crypto_trust::{load_trust, sign_envelope, verify_envelope, Reason, SignRequest, TrustStore};
use chrono::{DateTime, Utc};
use serde_json::Value;
use std::fs;

pub const SEED_FILE_ENV: &str = "AIGOV_AUTHORIZATION_SEED_FILE";
pub const TRUST_FILE_ENV: &str = "AIGOV_AUTHORIZATION_TRUST_FILE";
pub const PURPOSES: [&str; 3] = ["execution_authorization", "authorization_revocation", "approval_revocation"];
const SIGNER: &str = "core-authorization";
const PROFILE: &str = "hybrid-v1";

/// The trust issuer that holds the key for one purpose.
pub fn issuer_for(purpose: &str) -> String {
    format!("core-authorization/{purpose}")
}

struct PurposeKey {
    purpose: &'static str,
    ed25519_seed: [u8; 32],
    ml_dsa_65_seed: [u8; 32],
}

/// Core's authorization signing keys, one pair per purpose, with the trust they are checked against.
pub struct AuthorizationKeys {
    keys: Vec<PurposeKey>,
    trust: TrustStore,
}

/// Refuse a trust file that group or others can write. Only the owner may change what the verifier trusts. A trust file that others
/// can read is fine; one they can write is not. Unix only; other platforms have no mode bits to check.
pub fn refuse_group_or_other_writable(path: &str) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(path).map_err(|e| format!("{path}: {e}"))?.permissions().mode();
        if mode & 0o022 != 0 {
            return Err(format!("{path}: the trust file must not be writable by group or others"));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

/// Reads the six seed lines of the purpose keys, refusing a file that group or others can read.
fn read_seed_file(path: &str) -> Result<Vec<PurposeKey>, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(path).map_err(|e| format!("{path}: {e}"))?.permissions().mode();
        if mode & 0o077 != 0 {
            return Err(format!("{path}: the authorization seed file must not be readable by group or others"));
        }
    }
    let text = fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let mut lines = text.lines();
    let mut next = || -> Result<[u8; 32], String> {
        let bytes = hex::decode(lines.next().ok_or("authorization seed file needs six lines")?.trim())
            .map_err(|e| format!("authorization seed: {e}"))?;
        bytes.try_into().map_err(|_| "each authorization seed must be 32 bytes".to_string())
    };
    let mut out = Vec::new();
    for purpose in PURPOSES {
        let ed25519_seed = next()?;
        let ml_dsa_65_seed = next()?;
        out.push(PurposeKey { purpose, ed25519_seed, ml_dsa_65_seed });
    }
    Ok(out)
}

impl AuthorizationKeys {
    /// The configured keys, or `None` when no authorization key is configured. Set but inconsistent is an error (fail closed).
    /// `checkpoint_seeds` are the checkpoint seeds, if any: an authorization seed must differ from every one of them.
    pub fn from_env(now: DateTime<Utc>, checkpoint_seeds: &[[u8; 32]]) -> Result<Option<Self>, String> {
        let seed_path = match (env_nonempty(SEED_FILE_ENV), env_nonempty(TRUST_FILE_ENV)) {
            (None, None) => return Ok(None),
            (Some(s), Some(t)) => (s, t),
            _ => return Err(format!("{SEED_FILE_ENV} and {TRUST_FILE_ENV} must be set together")),
        };
        let (seeds_path, trust_path) = seed_path;
        let keys = read_seed_file(&seeds_path)?;
        refuse_group_or_other_writable(&trust_path)?;
        let text = fs::read_to_string(&trust_path).map_err(|e| format!("{trust_path}: {e}"))?;
        let doc: Value = serde_json::from_str(&text).map_err(|e| format!("{trust_path}: {e}"))?;
        let trust = load_trust(&doc).map_err(|e| format!("{trust_path}: {}", e.reason.as_str()))?;
        let me = AuthorizationKeys { keys, trust };
        me.refuse_shared_seeds(checkpoint_seeds)?;
        me.self_check(now)?;
        Ok(Some(me))
    }

    fn refuse_shared_seeds(&self, checkpoint_seeds: &[[u8; 32]]) -> Result<(), String> {
        for k in &self.keys {
            if checkpoint_seeds.iter().any(|s| *s == k.ed25519_seed || *s == k.ml_dsa_65_seed) {
                return Err("an authorization seed must not equal a checkpoint seed".to_string());
            }
        }
        for (i, a) in self.keys.iter().enumerate() {
            for b in self.keys.iter().skip(i + 1) {
                if a.ed25519_seed == b.ed25519_seed || a.ml_dsa_65_seed == b.ml_dsa_65_seed {
                    return Err("authorization seeds must be distinct per purpose".to_string());
                }
            }
        }
        Ok(())
    }

    /// Signs a probe for every purpose and verifies it against the trust file. Any mismatch refuses startup.
    fn self_check(&self, now: DateTime<Utc>) -> Result<(), String> {
        let created = now.format("%Y-%m-%dT%H:%M:%SZ").to_string();
        for k in &self.keys {
            let probe = serde_json::json!({"probe": k.purpose});
            let envelope = self.sign_envelope_for(k, &probe, &created, now)?;
            let reason = verify_envelope(&envelope, &probe, &self.trust, now, &[PROFILE], None);
            if reason != Reason::Ok {
                return Err(format!("authorization key for {} does not verify against the trust file: {}", k.purpose, reason.as_str()));
            }
        }
        Ok(())
    }

    fn key(&self, purpose: &str) -> Result<&PurposeKey, String> {
        self.keys.iter().find(|k| k.purpose == purpose).ok_or_else(|| format!("no authorization key for purpose {purpose}"))
    }

    fn sign_envelope_for(&self, k: &PurposeKey, payload: &Value, created_at_utc: &str, now: DateTime<Utc>) -> Result<Value, String> {
        let issuer = issuer_for(k.purpose);
        sign_envelope(&SignRequest {
            purpose: k.purpose,
            issuer_id: &issuer,
            signer: SIGNER,
            created_at_utc,
            expires_at_utc: None,
            payload,
            ed25519_seed: &k.ed25519_seed,
            ml_dsa_65_seed: &k.ml_dsa_65_seed,
            trust: &self.trust,
            now,
            profile: PROFILE,
            policy_bundle_digest: None,
        })
        .map_err(|e| format!("refused: {}", e.reason.as_str()))
    }

    /// Signs `payload` for `purpose` with that purpose's key. The envelope is produced by the trust layer's purpose-scoped signer, which
    /// refuses unless the key is trusted for this issuer, profile and purpose at `now`.
    pub fn sign(&self, purpose: &str, payload: &Value, created_at_utc: &str, now: DateTime<Utc>) -> Result<Signed, String> {
        let k = self.key(purpose)?;
        let envelope = self.sign_envelope_for(k, payload, created_at_utc, now)?;
        Ok(Signed { envelope, payload: payload.clone() })
    }

    /// The trust the keys are checked against. Verifiers use the same trust file.
    pub fn trust(&self) -> &TrustStore {
        &self.trust
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn purposes_are_three_distinct_names_and_issuers_are_per_purpose() {
        let names: std::collections::BTreeSet<&str> = PURPOSES.iter().copied().collect();
        assert_eq!(names.len(), 3);
        assert_eq!(issuer_for("approval_revocation"), "core-authorization/approval_revocation");
    }

    #[test]
    fn a_seed_file_with_too_few_lines_is_refused() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("seeds");
        std::fs::write(&path, "00\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(read_seed_file(path.to_str().unwrap()).is_err());
    }
}

#[cfg(all(test, unix))]
mod trust_file_writability {
    use super::refuse_group_or_other_writable;
    use std::os::unix::fs::PermissionsExt;

    fn file_with_mode(mode: u32) -> (tempfile::TempDir, String) {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("trust.json");
        std::fs::write(&path, "{}").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        let p = path.to_str().unwrap().to_string();
        (dir, p)
    }

    #[test]
    fn owner_only_and_read_only_for_others_are_accepted() {
        for mode in [0o600, 0o644, 0o640] {
            let (_d, p) = file_with_mode(mode);
            assert!(refuse_group_or_other_writable(&p).is_ok(), "mode {mode:o}");
        }
    }

    #[test]
    fn group_or_other_writable_is_refused() {
        for mode in [0o620, 0o602, 0o666, 0o664, 0o646] {
            let (_d, p) = file_with_mode(mode);
            let err = refuse_group_or_other_writable(&p).unwrap_err();
            assert!(err.contains("must not be writable by group or others"), "mode {mode:o}: {err}");
        }
    }

    #[test]
    fn a_missing_file_is_refused_not_ignored() {
        assert!(refuse_group_or_other_writable("/nonexistent/aigov-trust.json").is_err());
    }
}
