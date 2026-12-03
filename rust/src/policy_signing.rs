use crate::contracts::{AIGovPolicyV1, PolicySignatureV1};
use crate::aigov_environment::AIGovEnvironment;
use base64::Engine;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Algorithm names accepted in v3 records. Strict allowlist: anything else is refused.
pub const ALG_ED25519: &str = "Ed25519";
pub const ALLOWED_SIGNATURE_ALGS: &[&str] = &[ALG_ED25519];

#[derive(Debug, Clone)]
pub struct PolicyTrustStore {
    /// issuer_id -> list of Ed25519 public keys.
    pub ed25519_pubkeys: BTreeMap<String, Vec<VerifyingKey>>,
    /// issuer_id -> kid -> earliest revocation time. A signature created at or after this time
    /// with that key is refused. Signatures created before it stay valid for archival verification.
    pub revoked_keys: BTreeMap<String, BTreeMap<String, DateTime<Utc>>>,
}

#[derive(Debug, Clone, Deserialize)]
struct TrustConfigEd25519 {
    issuer_id: String,
    pubkeys_base64: Vec<String>,
    #[serde(default)]
    revoked_keys: Vec<TrustRevocationConfig>,
}

#[derive(Debug, Clone, Deserialize)]
struct TrustRevocationConfig {
    kid: String,
    revoked_at_utc: String,
}

/// Key identifier: lowercase hex SHA-256 of the raw 32-byte Ed25519 public key.
pub fn kid_for_verifying_key(vk: &VerifyingKey) -> String {
    hex::encode(Sha256::digest(vk.as_bytes()))
}

pub(crate) fn is_kid(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Parse an RFC 3339 timestamp. An offset is required (same rule as the Python verifier).
pub fn parse_rfc3339_utc(s: &str) -> Result<DateTime<Utc>, String> {
    DateTime::parse_from_rfc3339(s.trim())
        .map(|t| t.with_timezone(&Utc))
        .map_err(|_| format!("not an RFC 3339 timestamp with offset: {}", s.trim()))
}

/// Load trusted policy signing keys.
///
/// Format (JSON array). `revoked_keys` is optional:
/// `[{"issuer_id":"acme-security","pubkeys_base64":["..."],
///    "revoked_keys":[{"kid":"<64 hex>","revoked_at_utc":"2026-01-01T00:00:00Z"}]}]`
pub fn load_trust_store_from_env() -> Result<PolicyTrustStore, String> {
    let raw = std::env::var("AIGOV_POLICY_TRUST_ED25519_JSON")
        .ok()
        .unwrap_or_default();
    let t = raw.trim();
    if t.is_empty() {
        return Ok(PolicyTrustStore {
            ed25519_pubkeys: Default::default(),
            revoked_keys: Default::default(),
        });
    }
    let items: Vec<TrustConfigEd25519> = serde_json::from_str(t)
        .map_err(|e| format!("invalid AIGOV_POLICY_TRUST_ED25519_JSON: {e}"))?;
    let mut out: BTreeMap<String, Vec<VerifyingKey>> = Default::default();
    let mut revoked: BTreeMap<String, BTreeMap<String, DateTime<Utc>>> = Default::default();
    for it in items {
        if it.issuer_id.trim().is_empty() {
            return Err("invalid AIGOV_POLICY_TRUST_ED25519_JSON: issuer_id empty".to_string());
        }
        if it.pubkeys_base64.is_empty() {
            return Err(format!(
                "invalid AIGOV_POLICY_TRUST_ED25519_JSON: issuer_id={} has no keys",
                it.issuer_id
            ));
        }
        let issuer = it.issuer_id.trim().to_string();
        let mut keys: Vec<VerifyingKey> = Vec::new();
        for k in it.pubkeys_base64 {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(k.trim())
                .map_err(|e| format!("invalid base64 public key for issuer_id={issuer}: {e}"))?;
            let vk = VerifyingKey::try_from(bytes.as_slice())
                .map_err(|e| format!("invalid ed25519 public key for issuer_id={issuer}: {e}"))?;
            keys.push(vk);
        }
        for r in it.revoked_keys {
            let kid = r.kid.trim().to_ascii_lowercase();
            if !is_kid(&kid) {
                return Err(format!(
                    "invalid revoked_keys kid for issuer_id={issuer}: must be 64 lowercase hex chars"
                ));
            }
            let at = parse_rfc3339_utc(&r.revoked_at_utc)?;
            let slot = revoked
                .entry(issuer.clone())
                .or_default()
                .entry(kid)
                .or_insert(at);
            if at < *slot {
                *slot = at;
            }
        }
        out.insert(issuer, keys);
    }
    Ok(PolicyTrustStore {
        ed25519_pubkeys: out,
        revoked_keys: revoked,
    })
}

pub fn policy_payload_digest_sha256(policy: &AIGovPolicyV1) -> String {
    // Canonical payload for signing is the policy document with `signatures` removed,
    // and keys sorted recursively.
    let mut v = serde_json::to_value(policy).expect("policy serde");
    if let Some(obj) = v.as_object_mut() {
        obj.remove("signatures");
    }
    let v = sort_json_value(v);
    let bytes = serde_json::to_vec(&v).expect("policy canonical json");
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn sort_json_value(v: serde_json::Value) -> serde_json::Value {
    match v {
        serde_json::Value::Object(map) => {
            let mut items: Vec<(String, serde_json::Value)> = map.into_iter().collect();
            items.sort_by(|a, b| a.0.cmp(&b.0));
            let mut out = serde_json::Map::new();
            for (k, vv) in items {
                out.insert(k, sort_json_value(vv));
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(arr) => {
            serde_json::Value::Array(arr.into_iter().map(sort_json_value).collect())
        }
        other => other,
    }
}

/// Verify policy signatures at the current time (live use).
pub fn verify_policy_signatures(
    deployment_env: AIGovEnvironment,
    trust: &PolicyTrustStore,
    policy: &AIGovPolicyV1,
) -> Result<(), String> {
    verify_policy_signatures_as_of(deployment_env, trust, policy, Utc::now())
}

/// Verify policy signatures with an explicit reference time for expiry.
///
/// Live use passes the current time. Archival verification of a historical artifact passes the
/// record's creation time, which asks whether the signature was valid when it was made.
pub fn verify_policy_signatures_as_of(
    deployment_env: AIGovEnvironment,
    trust: &PolicyTrustStore,
    policy: &AIGovPolicyV1,
    as_of: DateTime<Utc>,
) -> Result<(), String> {
    if policy.signatures.is_empty() {
        return Err("policy is unsigned (no signatures)".to_string());
    }

    let payload_digest = policy_payload_digest_sha256(policy);

    // Fail closed on unknown signature kinds in staging/prod; allow in dev only.
    let mut any_ok = false;
    let mut last_err: Option<String> = None;

    for sig in policy.signatures.iter() {
        match sig.kind.as_str() {
            "ed25519" => {
                match verify_ed25519(deployment_env, trust, policy, &payload_digest, sig, as_of) {
                    Ok(()) => {
                        any_ok = true;
                        break;
                    }
                    Err(e) => last_err = Some(e),
                }
            }
            other => {
                let msg = format!("unsupported policy signature kind: {other}");
                if matches!(deployment_env, AIGovEnvironment::Dev) {
                    last_err = Some(msg);
                    continue;
                }
                return Err(msg);
            }
        }
    }

    if any_ok {
        Ok(())
    } else {
        Err(last_err.unwrap_or_else(|| "no valid policy signature found".to_string()))
    }
}

/// Signed digest for a v2 policy signature record. Binds the policy document digest, issuer,
/// signer, creation time and expiry, so none of them can be changed without invalidating the signature.
pub const POLICY_PAYLOAD_VERSION_V2: u64 = 2;
pub const POLICY_PAYLOAD_VERSION_V3: u64 = 3;

pub fn policy_signature_digest_v2(
    policy_digest_sha256: &str,
    issuer_id: &str,
    signer: &str,
    created_at_utc: &str,
    expires_at_utc: Option<&str>,
) -> String {
    let v = serde_json::json!({
        "payload_version": POLICY_PAYLOAD_VERSION_V2,
        "policy_digest_sha256": policy_digest_sha256,
        "issuer_id": issuer_id,
        "signer": signer,
        "created_at_utc": created_at_utc,
        "expires_at_utc": expires_at_utc,
    });
    crate::canonical_json::sha256_hex_bytes(&crate::canonical_json::canonical_json_bytes(&v))
}

/// Signed digest for a v3 policy record: v2 plus `alg` and `kid`. Mirrors python
/// `policy_signature_digest_v3`.
pub fn policy_signature_digest_v3(
    policy_digest_sha256: &str,
    issuer_id: &str,
    signer: &str,
    created_at_utc: &str,
    expires_at_utc: Option<&str>,
    alg: &str,
    kid: &str,
) -> String {
    let v = serde_json::json!({
        "payload_version": POLICY_PAYLOAD_VERSION_V3,
        "alg": alg,
        "kid": kid,
        "policy_digest_sha256": policy_digest_sha256,
        "issuer_id": issuer_id,
        "signer": signer,
        "created_at_utc": created_at_utc,
        "expires_at_utc": expires_at_utc,
    });
    crate::canonical_json::sha256_hex_bytes(&crate::canonical_json::canonical_json_bytes(&v))
}

/// Refuse a signature created at or after the key's revocation time. A record without a creation
/// time cannot be placed before the revocation, so it is refused for a revoked key.
pub(crate) fn check_not_revoked(
    trust: &PolicyTrustStore,
    issuer_id: &str,
    kid: &str,
    created: Option<DateTime<Utc>>,
) -> Result<(), String> {
    let Some(revoked_at) = trust.revoked_keys.get(issuer_id).and_then(|m| m.get(kid)) else {
        return Ok(());
    };
    match created {
        None => Err(format!("key {kid} is revoked and the record carries no creation time")),
        Some(c) if c >= *revoked_at => Err(format!(
            "key {kid} was revoked at {}; signature created later",
            revoked_at.to_rfc3339()
        )),
        Some(_) => Ok(()),
    }
}

pub(crate) fn check_not_expired(expires: Option<&str>, as_of: DateTime<Utc>) -> Result<(), String> {
    if let Some(exp) = expires {
        let exp_time = parse_rfc3339_utc(exp)
            .map_err(|_| "policy signature expires_at_utc is not RFC 3339".to_string())?;
        if as_of >= exp_time {
            return Err(format!("policy signature expired at {}", exp.trim()));
        }
    }
    Ok(())
}

fn verify_ed25519(
    deployment_env: AIGovEnvironment,
    trust: &PolicyTrustStore,
    policy: &AIGovPolicyV1,
    payload_digest: &str,
    sig: &PolicySignatureV1,
    as_of: DateTime<Utc>,
) -> Result<(), String> {
    if sig.payload_version == Some(POLICY_PAYLOAD_VERSION_V3) {
        return verify_ed25519_v3(trust, policy, payload_digest, sig, as_of);
    }

    let non_dev = !matches!(deployment_env, AIGovEnvironment::Dev);
    let issuer_id = policy.issuer.issuer_id.trim();

    // The message that was signed, and the digest the record must declare.
    let expected_digest = match sig.payload_version {
        Some(POLICY_PAYLOAD_VERSION_V2) => policy_signature_digest_v2(
            payload_digest,
            issuer_id,
            sig.signer.trim(),
            sig.created_at_utc.trim(),
            sig.expires_at_utc.as_deref().map(str::trim),
        ),
        None => {
            // Legacy (v1): covers the document only. Its expiry and signer label are unsigned, so an
            // expiry is refused outside development.
            if non_dev && sig.expires_at_utc.is_some() {
                return Err(
                    "legacy policy signature cannot carry expires_at_utc (metadata is not signed); re-sign with payload_version 3"
                        .to_string(),
                );
            }
            payload_digest.to_string()
        }
        Some(other) => {
            return Err(format!(
                "unsupported policy signature payload_version {other}"
            ))
        }
    };

    if sig.payload_digest_sha256.trim().to_ascii_lowercase() != expected_digest {
        return Err("policy signature payload_digest_sha256 mismatch".to_string());
    }

    if non_dev {
        check_not_expired(sig.expires_at_utc.as_deref().map(str::trim), as_of)?;
    }

    if sig.signature.encoding != "base64" {
        return Err(format!(
            "unsupported policy signature encoding: {}",
            sig.signature.encoding
        ));
    }

    let keys = trust
        .ed25519_pubkeys
        .get(issuer_id)
        .ok_or_else(|| format!("no trusted keys for policy issuer_id={issuer_id}"))?;

    let sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(sig.signature.value.trim())
        .map_err(|e| format!("invalid signature base64: {e}"))?;
    let sig_obj = Signature::from_slice(sig_bytes.as_slice())
        .map_err(|e| format!("invalid ed25519 signature bytes: {e}"))?;

    let msg = expected_digest.as_bytes();
    // Legacy path: the key is found by trial. Revocation is judged on the key that verified it.
    let created = if sig.payload_version == Some(POLICY_PAYLOAD_VERSION_V2) {
        Some(parse_rfc3339_utc(&sig.created_at_utc)?)
    } else {
        None
    };
    for vk in keys.iter() {
        if vk.verify_strict(msg, &sig_obj).is_ok() {
            return check_not_revoked(trust, issuer_id, &kid_for_verifying_key(vk), created);
        }
    }

    Err("ed25519 signature verification failed for all trusted keys".to_string())
}

/// Strict v3 path: the record names its algorithm and key id; exactly that key verifies it.
fn verify_ed25519_v3(
    trust: &PolicyTrustStore,
    policy: &AIGovPolicyV1,
    payload_digest: &str,
    sig: &PolicySignatureV1,
    as_of: DateTime<Utc>,
) -> Result<(), String> {
    let issuer_id = policy.issuer.issuer_id.trim();
    let alg = sig.alg.as_deref().unwrap_or("");
    if !ALLOWED_SIGNATURE_ALGS.contains(&alg) {
        return Err(format!("unsupported policy signature alg {alg:?}"));
    }
    let kid = sig.kid.as_deref().unwrap_or("").trim().to_ascii_lowercase();
    if !is_kid(&kid) {
        return Err("policy signature kid must be 64 lowercase hex chars".to_string());
    }
    let signer = sig.signer.trim();
    let created_raw = sig.created_at_utc.trim();
    if signer.is_empty() || created_raw.is_empty() {
        return Err("policy signature signer and created_at_utc are required".to_string());
    }
    let created = parse_rfc3339_utc(created_raw)?;
    let expires = sig.expires_at_utc.as_deref().map(str::trim);

    let expected = policy_signature_digest_v3(
        payload_digest,
        issuer_id,
        signer,
        created_raw,
        expires,
        alg,
        &kid,
    );
    if sig.payload_digest_sha256.trim().to_ascii_lowercase() != expected {
        return Err("policy signature payload_digest_sha256 mismatch".to_string());
    }

    check_not_expired(expires, as_of)?;
    check_not_revoked(trust, issuer_id, &kid, Some(created))?;

    if sig.signature.encoding != "base64" {
        return Err(format!(
            "unsupported policy signature encoding: {}",
            sig.signature.encoding
        ));
    }
    let keys = trust
        .ed25519_pubkeys
        .get(issuer_id)
        .ok_or_else(|| format!("no trusted keys for policy issuer_id={issuer_id}"))?;
    let matching: Vec<&VerifyingKey> = keys
        .iter()
        .filter(|vk| kid_for_verifying_key(vk) == kid)
        .collect();
    let vk = match matching.as_slice() {
        [one] => *one,
        [] => return Err(format!("no trusted key with kid {kid} for policy issuer_id={issuer_id}")),
        _ => return Err(format!("ambiguous trusted keys for kid {kid}")),
    };

    let sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(sig.signature.value.trim())
        .map_err(|e| format!("invalid signature base64: {e}"))?;
    let sig_obj = Signature::from_slice(sig_bytes.as_slice())
        .map_err(|e| format!("invalid ed25519 signature bytes: {e}"))?;
    vk.verify_strict(expected.as_bytes(), &sig_obj)
        .map_err(|_| "ed25519 signature verification failed for the record's key".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Cross-language vector: `aigov_py.policy_bundle_signing.policy_signature_digest_v2` asserts the
    /// same digests in `python/tests/test_policy_bundle_v2.py`.
    #[test]
    fn policy_signature_digest_v2_matches_python_mirror_vector() {
        assert_eq!(
            policy_signature_digest_v2(
                &"a".repeat(64),
                "iss",
                "ci",
                "2026-01-01T00:00:00Z",
                Some("2999-01-01T00:00:00Z"),
            ),
            "f038c7ff58adc61c0bbb1c4803f7aaf87e01f78a55dd118ae5409ab91a4a4466"
        );
        assert_eq!(
            policy_signature_digest_v2(&"a".repeat(64), "iss", "ci", "2026-01-01T00:00:00Z", None,),
            "4921b668db2abb463a835ab0165f9694ba966a204c400205b0cbf3bbb4bf5da7"
        );
    }
}
