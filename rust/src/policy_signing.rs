use crate::aigov_environment::AIGovEnvironment;
use crate::contracts::{AIGovPolicyV1, PolicySignatureV1};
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
    /// issuer_id -> kid -> claimed revocation time. The time is an operator-supplied claim, kept
    /// for audit. Live verification refuses every signature by a listed key.
    pub revoked_keys: BTreeMap<String, BTreeMap<String, DateTime<Utc>>>,
    /// issuer_id -> maximum active period of a signing key in days (trust configuration only).
    pub max_active_days: BTreeMap<String, i64>,
    /// issuer_id -> kid -> operator-recorded activation time (trust configuration only).
    pub activations: BTreeMap<String, BTreeMap<String, DateTime<Utc>>>,
}

#[derive(Debug, Clone, Deserialize)]
struct TrustConfigEd25519 {
    issuer_id: String,
    pubkeys_base64: Vec<String>,
    #[serde(default)]
    revoked_keys: Vec<TrustRevocationConfig>,
    #[serde(default)]
    max_active_signing_key_days: Option<i64>,
    #[serde(default)]
    key_activations: Vec<KeyActivationConfig>,
}

#[derive(Debug, Clone, Deserialize)]
struct KeyActivationConfig {
    kid: String,
    activated_at_utc: String,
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
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Parse an RFC 3339 timestamp. An offset is required (same rule as the Python verifier).
pub fn parse_rfc3339_utc(s: &str) -> Result<DateTime<Utc>, String> {
    DateTime::parse_from_rfc3339(s.trim())
        .map(|t| t.with_timezone(&Utc))
        .map_err(|_| format!("not an RFC 3339 timestamp with offset: {}", s.trim()))
}

/// Canonical v3 timestamp: UTC, whole seconds, literal `Z` (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn canonical_utc_timestamp(s: &str) -> Result<String, String> {
    Ok(parse_rfc3339_utc(s)?
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string())
}

/// Refuse any other spelling of a v3 timestamp (equal instants must not yield different digests).
pub fn require_canonical_timestamp(s: &str, label: &str) -> Result<(), String> {
    let canonical = canonical_utc_timestamp(s)?;
    if s.trim() != canonical {
        return Err(format!(
            "{label} must be canonical UTC 'YYYY-MM-DDTHH:MM:SSZ' (got {:?})",
            s.trim()
        ));
    }
    Ok(())
}

/// True when `now` is at or after the claimed expiry.
pub(crate) fn expired_at(expires: &str, now: DateTime<Utc>) -> Result<bool, String> {
    Ok(now >= parse_rfc3339_utc(expires)?)
}

/// A key listed as revoked for this issuer. Applies to every signature, whatever time it claims.
pub fn is_key_revoked(trust: &PolicyTrustStore, issuer_id: &str, kid: &str) -> bool {
    trust
        .revoked_keys
        .get(issuer_id)
        .is_some_and(|m| m.contains_key(kid))
}

/// (activated_at_utc, max_active_signing_key_days) from the trust configuration.
pub fn lifecycle_for(
    trust: &PolicyTrustStore,
    issuer_id: &str,
    kid: &str,
) -> (Option<String>, Option<i64>) {
    let activated = trust
        .activations
        .get(issuer_id)
        .and_then(|m| m.get(kid))
        .map(|t| t.to_rfc3339());
    (activated, trust.max_active_days.get(issuer_id).copied())
}

/// Active-period status at `when`: `no_limit`, `active`, `not_yet_active`, `max_age_exceeded`,
/// or `no_activation_record`. Only `no_limit` and `active` allow use.
pub fn key_window_status(
    trust: &PolicyTrustStore,
    issuer_id: &str,
    kid: &str,
    when: DateTime<Utc>,
) -> &'static str {
    let Some(days) = trust.max_active_days.get(issuer_id) else {
        return "no_limit";
    };
    let Some(activated) = trust.activations.get(issuer_id).and_then(|m| m.get(kid)) else {
        return "no_activation_record";
    };
    if when < *activated {
        "not_yet_active"
    } else if when >= *activated + chrono::Duration::days(*days) {
        "max_age_exceeded"
    } else {
        "active"
    }
}

pub fn enforce_key_window(
    trust: &PolicyTrustStore,
    issuer_id: &str,
    kid: &str,
    when: DateTime<Utc>,
) -> Result<(), String> {
    match key_window_status(trust, issuer_id, kid, when) {
        "no_limit" | "active" => Ok(()),
        status => Err(format!("signing key {kid} is not usable: {status}")),
    }
}

/// Signing-time check for callers that hold the trust configuration: the key must be listed for
/// the issuer, not revoked, and inside its active period now.
pub fn check_signing_key(
    trust: &PolicyTrustStore,
    issuer_id: &str,
    kid: &str,
    now: DateTime<Utc>,
) -> Result<(), String> {
    let listed = trust
        .ed25519_pubkeys
        .get(issuer_id)
        .is_some_and(|keys| keys.iter().any(|vk| kid_for_verifying_key(vk) == kid));
    if !listed {
        return Err(format!(
            "signing key {kid} is not listed in the trust configuration for issuer {issuer_id}"
        ));
    }
    if is_key_revoked(trust, issuer_id, kid) {
        return Err(format!("signing key {kid} is revoked and must not sign"));
    }
    enforce_key_window(trust, issuer_id, kid, now)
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
            max_active_days: Default::default(),
            activations: Default::default(),
        });
    }
    let items: Vec<TrustConfigEd25519> = serde_json::from_str(t)
        .map_err(|e| format!("invalid AIGOV_POLICY_TRUST_ED25519_JSON: {e}"))?;
    let mut out: BTreeMap<String, Vec<VerifyingKey>> = Default::default();
    let mut revoked: BTreeMap<String, BTreeMap<String, DateTime<Utc>>> = Default::default();
    let mut max_days: BTreeMap<String, i64> = Default::default();
    let mut activations: BTreeMap<String, BTreeMap<String, DateTime<Utc>>> = Default::default();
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
        if let Some(days) = it.max_active_signing_key_days {
            if days < 1 {
                return Err(format!(
                    "invalid max_active_signing_key_days for issuer_id={issuer}: must be a positive integer"
                ));
            }
            max_days.insert(issuer.clone(), days);
        }
        for a in it.key_activations {
            let kid = a.kid.trim().to_ascii_lowercase();
            if !is_kid(&kid) {
                return Err(format!(
                    "invalid key_activations kid for issuer_id={issuer}"
                ));
            }
            let at = parse_rfc3339_utc(&a.activated_at_utc)?;
            activations
                .entry(issuer.clone())
                .or_default()
                .insert(kid, at);
        }
        out.insert(issuer, keys);
    }
    Ok(PolicyTrustStore {
        ed25519_pubkeys: out,
        revoked_keys: revoked,
        max_active_days: max_days,
        activations,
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

pub const POLICY_PAYLOAD_VERSION_V2: u64 = 2;
pub const POLICY_PAYLOAD_VERSION_V3: u64 = 3;

/// Signed digest for a v2 policy signature record. Mirrors python `policy_signature_digest_v2`.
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

/// Facts established by the cryptographic check of one record. Times are claims.
#[derive(Debug, Clone)]
pub struct RecordFacts {
    pub version: Option<u64>,
    pub kid: String,
    pub claimed_created_at_utc: Option<String>,
    pub claimed_expires_at_utc: Option<String>,
}

/// RFC 3161 timestamp attached to a signature record (`timestamp` object). Only a verified token
/// yields a time; see `crate::rfc3161`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimestampRecordV1 {
    #[serde(rename = "type")]
    pub kind: String,
    pub token_base64: String,
    pub nonce: u64,
}

/// Archival status vocabulary, identical to `archival_status` in Python.
/// Time-based statuses appear only when `verified_time` comes from a verified timestamp.
pub fn archival_status(
    signature_valid: bool,
    key_revoked: bool,
    verified_time: Option<DateTime<Utc>>,
    revoked_at: Option<DateTime<Utc>>,
    window_at_verified_time: Option<&str>,
    time_trust: &str,
) -> &'static str {
    if !signature_valid {
        return "invalid";
    }
    if time_trust == "rejected" {
        return "timestamp_rejected";
    }
    if let Some(t) = verified_time {
        if revoked_at.is_some_and(|r| t >= r) {
            return "signed_after_revocation";
        }
        if !matches!(
            window_at_verified_time,
            None | Some("no_limit") | Some("active")
        ) {
            return "signed_outside_active_period";
        }
        if time_trust == "partially_verified" {
            return "signature_valid_time_partially_verified";
        }
        return "signature_valid_time_verified";
    }
    if key_revoked {
        return "key_revoked_time_unverified";
    }
    "signature_valid_time_unverified"
}

/// Per-record report for archival verification. Claimed times are copied and labelled as claims.
#[derive(Debug, Clone)]
pub struct RecordReport {
    pub index: usize,
    pub version: Option<u64>,
    pub issuer_id: String,
    pub kid: Option<String>,
    pub signature_valid: bool,
    pub key_revoked: bool,
    pub claimed_created_at_utc: Option<String>,
    pub claimed_expires_at_utc: Option<String>,
    pub error: Option<String>,
    /// Lifecycle as configured in the trust store (operator data).
    pub key_activated_at_utc: Option<String>,
    pub max_active_signing_key_days: Option<i64>,
    pub revoked_at_utc: Option<DateTime<Utc>>,
    /// Set only from a verified RFC 3161 token.
    pub verified_signing_time_utc: Option<DateTime<Utc>>,
    pub timestamp_reason: Option<String>,
    pub window_at_verified_time: Option<String>,
    /// none | not_verified | partially_verified | verified | rejected (see `crate::rfc3161`).
    pub time_trust: &'static str,
    pub revocation_status: Option<&'static str>,
    pub policy_status: Option<&'static str>,
}

impl RecordReport {
    pub fn invalid(index: usize, version: Option<u64>, issuer_id: &str, error: String) -> Self {
        RecordReport {
            index,
            version,
            issuer_id: issuer_id.to_string(),
            kid: None,
            signature_valid: false,
            key_revoked: false,
            claimed_created_at_utc: None,
            claimed_expires_at_utc: None,
            error: Some(error),
            key_activated_at_utc: None,
            max_active_signing_key_days: None,
            revoked_at_utc: None,
            verified_signing_time_utc: None,
            timestamp_reason: None,
            window_at_verified_time: None,
            time_trust: "none",
            revocation_status: None,
            policy_status: None,
        }
    }

    pub fn from_facts(
        index: usize,
        issuer_id: &str,
        facts: RecordFacts,
        trust: &PolicyTrustStore,
    ) -> Self {
        let (activated, max_days) = lifecycle_for(trust, issuer_id, &facts.kid);
        let revoked_at = trust
            .revoked_keys
            .get(issuer_id)
            .and_then(|m| m.get(&facts.kid))
            .copied();
        RecordReport {
            index,
            version: facts.version,
            issuer_id: issuer_id.to_string(),
            key_revoked: is_key_revoked(trust, issuer_id, &facts.kid),
            kid: Some(facts.kid),
            signature_valid: true,
            claimed_created_at_utc: facts.claimed_created_at_utc,
            claimed_expires_at_utc: facts.claimed_expires_at_utc,
            error: None,
            key_activated_at_utc: activated,
            max_active_signing_key_days: max_days,
            revoked_at_utc: revoked_at,
            verified_signing_time_utc: None,
            timestamp_reason: None,
            window_at_verified_time: None,
            time_trust: "none",
            revocation_status: None,
            policy_status: None,
        }
    }

    pub fn status(&self) -> &'static str {
        archival_status(
            self.signature_valid,
            self.key_revoked,
            self.verified_signing_time_utc,
            self.revoked_at_utc,
            self.window_at_verified_time.as_deref(),
            self.time_trust,
        )
    }

    pub fn signing_time_verified(&self) -> bool {
        self.verified_signing_time_utc.is_some()
    }
}

/// Verify the record's timestamp (if any) and, only when it verifies, set the verified signing time
/// and the key window at that time. Otherwise the time stays unverified.
/// Operator-configured verification of RFC 3161 tokens. Nothing here is a default.
pub struct TimestampTrustConfig<'a> {
    pub ca_file: &'a std::path::Path,
    pub untrusted_file: Option<&'a std::path::Path>,
    /// Expected TSA policy OID. `None` means the policy is not checked (and not claimed as verified).
    pub expected_policy_oid: Option<&'a str>,
    /// Operator-supplied PEM CRLs for the TSA certificate. Empty means no revocation data.
    pub crl_files: &'a [std::path::PathBuf],
}

/// Verify the record's timestamp (if any). A verified token (fully or partially) sets the verified signing
/// time and the key window at that time. A rejected token sets no time. Otherwise the time stays unverified.
pub fn apply_timestamp(
    report: &mut RecordReport,
    trust: &PolicyTrustStore,
    signature_value_b64: &str,
    timestamp: Option<&TimestampRecordV1>,
    config: Option<&TimestampTrustConfig>,
) {
    let Some(ts) = timestamp else {
        report.timestamp_reason = Some("no timestamp".to_string());
        report.time_trust = "none";
        return;
    };
    if ts.kind != "rfc3161" {
        report.timestamp_reason = Some("unsupported timestamp type".to_string());
        report.time_trust = "not_verified";
        return;
    }
    let Some(cfg) = config else {
        report.timestamp_reason = Some("no timestamp trust root configured".to_string());
        report.time_trust = "not_verified";
        return;
    };
    let result = crate::rfc3161::verify_signature_timestamp(
        signature_value_b64,
        &ts.token_base64,
        ts.nonce,
        cfg.ca_file,
        cfg.untrusted_file,
        cfg.expected_policy_oid,
        cfg.crl_files,
    );
    report.timestamp_reason = Some(result.reason.clone());
    report.time_trust = result.time_trust();
    report.revocation_status = Some(result.revocation_status);
    report.policy_status = Some(result.policy_status);
    if let (true, Some(t), Some(kid)) = (result.verified(), result.gen_time_utc, report.kid.clone())
    {
        report.window_at_verified_time =
            Some(key_window_status(trust, &report.issuer_id, &kid, t).to_string());
        report.verified_signing_time_utc = Some(t);
    }
}

/// Cryptographic and digest check of one policy record. Does not decide expiry or revocation.
fn check_policy_record_crypto(
    trust: &PolicyTrustStore,
    policy: &AIGovPolicyV1,
    payload_digest: &str,
    sig: &PolicySignatureV1,
) -> Result<RecordFacts, String> {
    let issuer_id = policy.issuer.issuer_id.trim();
    if sig.signature.encoding != "base64" {
        return Err(format!(
            "unsupported policy signature encoding: {}",
            sig.signature.encoding
        ));
    }
    let sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(sig.signature.value.trim())
        .map_err(|e| format!("invalid signature base64: {e}"))?;
    let sig_obj = Signature::from_slice(sig_bytes.as_slice())
        .map_err(|e| format!("invalid ed25519 signature bytes: {e}"))?;
    let recorded = sig.payload_digest_sha256.trim().to_ascii_lowercase();
    let keys = trust
        .ed25519_pubkeys
        .get(issuer_id)
        .ok_or_else(|| format!("no trusted keys for policy issuer_id={issuer_id}"))?;

    match sig.payload_version {
        Some(POLICY_PAYLOAD_VERSION_V3) => {
            // Strict path: the record names its algorithm and key; exactly that key verifies it.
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
            require_canonical_timestamp(created_raw, "created_at_utc")?;
            let expires = sig.expires_at_utc.as_deref().map(str::trim);
            if let Some(e) = expires {
                require_canonical_timestamp(e, "expires_at_utc")?;
            }
            let expected = policy_signature_digest_v3(
                payload_digest,
                issuer_id,
                signer,
                created_raw,
                expires,
                alg,
                &kid,
            );
            if recorded != expected {
                return Err("policy signature payload_digest_sha256 mismatch".to_string());
            }
            let matching: Vec<&VerifyingKey> = keys
                .iter()
                .filter(|vk| kid_for_verifying_key(vk) == kid)
                .collect();
            let vk = match matching.as_slice() {
                [one] => *one,
                // Same operator-facing refusal as an untrusted signature without a kid; the kid detail follows it.
                [] => {
                    return Err(format!(
                        "ed25519 signature verification failed for all trusted keys (no trusted key with kid {kid} for policy issuer_id={issuer_id})"
                    ))
                }
                _ => return Err(format!("ambiguous trusted keys for kid {kid}")),
            };
            vk.verify_strict(expected.as_bytes(), &sig_obj)
                .map_err(|_| {
                    "ed25519 signature verification failed for the record's key".to_string()
                })?;
            Ok(RecordFacts {
                version: Some(POLICY_PAYLOAD_VERSION_V3),
                kid,
                claimed_created_at_utc: Some(created_raw.to_string()),
                claimed_expires_at_utc: expires.map(str::to_string),
            })
        }
        Some(POLICY_PAYLOAD_VERSION_V2) => {
            let created_raw = sig.created_at_utc.trim();
            let expires = sig.expires_at_utc.as_deref().map(str::trim);
            if let Some(e) = expires {
                parse_rfc3339_utc(e)?;
            }
            let expected = policy_signature_digest_v2(
                payload_digest,
                issuer_id,
                sig.signer.trim(),
                created_raw,
                expires,
            );
            if recorded != expected {
                return Err("policy signature payload_digest_sha256 mismatch".to_string());
            }
            let kid = trial_kid(keys, &expected, &sig_obj)?;
            Ok(RecordFacts {
                version: Some(POLICY_PAYLOAD_VERSION_V2),
                kid,
                claimed_created_at_utc: Some(created_raw.to_string()),
                claimed_expires_at_utc: expires.map(str::to_string),
            })
        }
        None => {
            // Legacy v1: covers the document only; it carries no expiry and no signed metadata.
            if sig.expires_at_utc.is_some() {
                return Err(
                    "legacy policy signature cannot carry expires_at_utc (metadata is not signed); re-sign with payload_version 3"
                        .to_string(),
                );
            }
            if recorded != payload_digest {
                return Err("policy signature payload_digest_sha256 mismatch".to_string());
            }
            let kid = trial_kid(keys, payload_digest, &sig_obj)?;
            Ok(RecordFacts {
                version: None,
                kid,
                claimed_created_at_utc: None,
                claimed_expires_at_utc: None,
            })
        }
        Some(other) => Err(format!(
            "unsupported policy signature payload_version {other}"
        )),
    }
}

/// Legacy path: find the key by trial and return its kid. Only used for v1 and v2 records.
fn trial_kid(keys: &[VerifyingKey], message: &str, sig: &Signature) -> Result<String, String> {
    for vk in keys.iter() {
        if vk.verify_strict(message.as_bytes(), sig).is_ok() {
            return Ok(kid_for_verifying_key(vk));
        }
    }
    Err("ed25519 signature verification failed for all trusted keys".to_string())
}

/// Verify policy signatures at the current time (live use).
///
/// Requires one valid signature by a trusted, non-revoked key, and a claimed expiry (if any)
/// that has not passed. Revoked keys are refused whatever time they claim.
pub fn verify_policy_signatures(
    deployment_env: AIGovEnvironment,
    trust: &PolicyTrustStore,
    policy: &AIGovPolicyV1,
) -> Result<(), String> {
    if policy.signatures.is_empty() {
        return Err("policy is unsigned (no signatures)".to_string());
    }
    let payload_digest = policy_payload_digest_sha256(policy);
    let now = Utc::now();
    let issuer_id = policy.issuer.issuer_id.trim();

    let mut last_err: Option<String> = None;
    for sig in policy.signatures.iter() {
        match sig.kind.as_str() {
            // Hybrid records are judged by `verify_hybrid_policy`, never by the classical path.
            "hybrid-v1" => continue,
            "ed25519" => match check_policy_record_crypto(trust, policy, &payload_digest, sig) {
                Ok(facts) => {
                    if let Some(exp) = facts.claimed_expires_at_utc.as_deref() {
                        if expired_at(exp, now)? {
                            last_err = Some(format!("policy signature expired at {exp}"));
                            continue;
                        }
                    }
                    if let Err(e) = enforce_key_window(trust, issuer_id, &facts.kid, now) {
                        last_err = Some(e);
                        continue;
                    }
                    if is_key_revoked(trust, issuer_id, &facts.kid) {
                        last_err = Some(format!(
                            "key {} is revoked; signatures by this key are refused",
                            facts.kid
                        ));
                        continue;
                    }
                    return Ok(());
                }
                Err(e) => last_err = Some(e),
            },
            other => {
                let msg = format!("unsupported policy signature kind: {other}");
                // Fail closed on unknown kinds outside development.
                if matches!(deployment_env, AIGovEnvironment::Dev) {
                    last_err = Some(msg);
                    continue;
                }
                return Err(msg);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| "no valid policy signature found".to_string()))
}

/// Archival check: one report per record. Does not decide. Expiry is not applied (it limits use,
/// not the historical validity of a signature), and no claimed time is presented as verified.
/// `timestamp` is the operator-configured TSA trust (CA, expected policy, CRLs); without it no time is verified.
pub fn check_policy_signatures_archival(
    trust: &PolicyTrustStore,
    policy: &AIGovPolicyV1,
    timestamp: Option<&TimestampTrustConfig>,
) -> Vec<RecordReport> {
    let payload_digest = policy_payload_digest_sha256(policy);
    let issuer_id = policy.issuer.issuer_id.trim().to_string();
    policy
        .signatures
        .iter()
        .enumerate()
        .map(|(index, sig)| {
            if sig.kind != "ed25519" {
                return RecordReport::invalid(
                    index,
                    sig.payload_version,
                    &issuer_id,
                    format!("unsupported policy signature kind: {}", sig.kind),
                );
            }
            match check_policy_record_crypto(trust, policy, &payload_digest, sig) {
                Ok(facts) => {
                    let mut report = RecordReport::from_facts(index, &issuer_id, facts, trust);
                    apply_timestamp(
                        &mut report,
                        trust,
                        &sig.signature.value,
                        sig.timestamp.as_ref(),
                        timestamp,
                    );
                    report
                }
                Err(e) => RecordReport::invalid(index, sig.payload_version, &issuer_id, e),
            }
        })
        .collect()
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

// ---------------------------------------------------------------------------------------------------------
// Verification profiles and hybrid bundle signatures.
//
// The operator selects the profile (`AIGOV_POLICY_PROFILE`). It is never inferred from the bundle. `classical`
// (the default, and the current behaviour) requires a valid Ed25519 record. `hybrid-v1` requires a valid hybrid
// record; classical records do not count under it, so a classical-only bundle is refused rather than downgraded.
// A hybrid record carries a trust-layer envelope (`aigov.signed.v2`, purpose `policy_bundle`) whose payload is the
// bundle exactly as read from disk, without its `signatures`. The envelope is verified by the shared trust layer,
// which requires both signatures and judges key validity at the verifier's clock, never at the signer's claimed time.
// ---------------------------------------------------------------------------------------------------------

/// Verification profile for governance policy bundles. Chosen by the operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyProfile {
    /// Ed25519 records are required (current behaviour). Hybrid records are ignored by this profile.
    Classical,
    /// Hybrid-v1 records are required. Classical records do not count; there is no silent classical fallback.
    HybridV1,
}

/// Read `AIGOV_POLICY_PROFILE`. Unset or empty selects `classical`. An unknown value refuses to start.
pub fn policy_profile_from_env() -> Result<PolicyProfile, String> {
    match std::env::var("AIGOV_POLICY_PROFILE")
        .ok()
        .as_deref()
        .map(str::trim)
    {
        None | Some("") | Some("classical") => Ok(PolicyProfile::Classical),
        Some("hybrid-v1") => Ok(PolicyProfile::HybridV1),
        Some(other) => Err(format!(
            "Invalid policy configuration: AIGOV_POLICY_PROFILE {other:?} is unknown; expected classical or hybrid-v1"
        )),
    }
}

/// Load the trust-layer trust file named by `AIGOV_TRUST_LAYER_FILE`, if set. Operator-controlled roots only.
pub fn trust_layer_from_env() -> Result<Option<crate::crypto_trust::TrustStore>, String> {
    let Some(path) = std::env::var("AIGOV_TRUST_LAYER_FILE")
        .ok()
        .filter(|s| !s.trim().is_empty())
    else {
        return Ok(None);
    };
    let text = std::fs::read_to_string(path.trim())
        .map_err(|e| format!("trust layer file unreadable: {e}"))?;
    let doc: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("trust layer file is not JSON: {e}"))?;
    crate::crypto_trust::load_trust(&doc)
        .map(Some)
        .map_err(|e| format!("trust layer file refused: {}", e.reason.as_str()))
}

/// The bundle as the trust layer signs it: the document read from disk, without its `signatures`.
fn hybrid_payload(raw: &serde_json::Value) -> Result<serde_json::Value, String> {
    let mut payload = raw.clone();
    match payload.as_object_mut() {
        Some(obj) => {
            obj.remove("signatures");
            Ok(payload)
        }
        None => Err("policy bundle must be a JSON object".to_string()),
    }
}

/// Verify the hybrid records of a bundle. At least one must verify. A verified record binds the envelope's
/// issuer and signer to the bundle, and the envelope's payload to this exact document.
pub fn verify_hybrid_policy(
    trust: &crate::crypto_trust::TrustStore,
    raw: &serde_json::Value,
    policy: &AIGovPolicyV1,
    now: DateTime<Utc>,
) -> Result<(), String> {
    verify_hybrid_policy_at(trust, raw, policy, now, now)
}

/// Historical verification: was this bundle valid when it was accepted? `accepted_at` must come from the
/// append-only revision history (`policy_anchor::accepted_at`), never from a signer-claimed time. Signature
/// expiry and key validity are both judged at that trusted time, so a key revoked after acceptance does not
/// invalidate evidence accepted before the revocation, and a key revoked before acceptance refuses it.
pub fn verify_hybrid_policy_as_of(
    trust: &crate::crypto_trust::TrustStore,
    raw: &serde_json::Value,
    policy: &AIGovPolicyV1,
    accepted_at: DateTime<Utc>,
) -> Result<(), String> {
    verify_hybrid_policy_at(trust, raw, policy, accepted_at, accepted_at)
}

fn verify_hybrid_policy_at(
    trust: &crate::crypto_trust::TrustStore,
    raw: &serde_json::Value,
    policy: &AIGovPolicyV1,
    now: DateTime<Utc>,
    key_time: DateTime<Utc>,
) -> Result<(), String> {
    let payload = hybrid_payload(raw)?;
    let bundle_digest = crate::crypto_trust::payload_digest(&payload)
        .map_err(|e| format!("policy bundle payload refused: {}", e.reason.as_str()))?;
    let issuer_id = policy.issuer.issuer_id.trim();
    let mut last_err: Option<String> = None;
    for sig in policy.signatures.iter().filter(|s| s.kind == "hybrid-v1") {
        let Some(envelope) = sig.envelope.as_ref() else {
            last_err = Some("hybrid-v1 record has no envelope".to_string());
            continue;
        };
        if sig.payload_digest_sha256.trim().to_ascii_lowercase() != bundle_digest {
            last_err = Some("hybrid-v1 record is bound to a different bundle digest".to_string());
            continue;
        }
        if envelope.get("issuer_id").and_then(|v| v.as_str()) != Some(issuer_id) {
            last_err =
                Some("hybrid-v1 envelope issuer does not match the bundle issuer".to_string());
            continue;
        }
        if envelope.get("signer").and_then(|v| v.as_str()) != Some(sig.signer.as_str()) {
            last_err = Some("hybrid-v1 envelope signer does not match the record".to_string());
            continue;
        }
        // A bundle may only be authorized by an envelope made for the policy_bundle purpose. Any other purpose
        // that the trust file happens to scope to the same key is a substitution, not a policy signature.
        if envelope.get("purpose").and_then(|v| v.as_str()) != Some("policy_bundle") {
            last_err = Some("hybrid-v1 envelope is not for the policy_bundle purpose".to_string());
            continue;
        }
        // Both signatures, the purpose domain, key scope and validity at `now` are judged by the trust layer.
        let reason = crate::crypto_trust::verify_envelope_with_key_time(
            envelope,
            &payload,
            trust,
            now,
            &["hybrid-v1"],
            Some(&bundle_digest),
            Some(key_time),
        );
        if reason == crate::crypto_trust::Reason::Ok {
            // The signing key must be bound to every tenant the bundle selects. Refused otherwise, fail closed.
            let scope = crate::crypto_trust::key_for_envelope(trust, envelope)
                .ok_or_else(|| "hybrid-v1 envelope names no registered key".to_string())
                .and_then(|key| {
                    crate::crypto_trust::key_covers_tenants(key, &policy.selectors.tenants)
                });
            match scope {
                Ok(()) => return Ok(()),
                Err(e) => {
                    last_err = Some(format!("hybrid-v1 policy signature refused: {e}"));
                    continue;
                }
            }
        }
        last_err = Some(format!(
            "hybrid-v1 policy signature refused: {}",
            reason.as_str()
        ));
    }
    Err(last_err.unwrap_or_else(|| {
        "no valid hybrid-v1 policy signature (classical records do not satisfy the hybrid-v1 profile)".to_string()
    }))
}

/// Verify a bundle under a profile. This is the only verification entry point the loaders use.
/// `legacy` is required for `Classical`; `trust_layer` is required for `HybridV1`.
pub fn verify_policy_bundle(
    deployment_env: AIGovEnvironment,
    profile: PolicyProfile,
    legacy: Option<&PolicyTrustStore>,
    trust_layer: Option<&crate::crypto_trust::TrustStore>,
    raw: &serde_json::Value,
    policy: &AIGovPolicyV1,
    now: DateTime<Utc>,
) -> Result<(), String> {
    match profile {
        PolicyProfile::Classical => {
            let legacy = legacy.ok_or_else(|| {
                "Invalid policy configuration: refusing to start — AIGOV_POLICY_TRUST_ED25519_JSON required for signed policy verification".to_string()
            })?;
            verify_policy_signatures(deployment_env, legacy, policy)
        }
        PolicyProfile::HybridV1 => {
            let trust = trust_layer.ok_or_else(|| {
                "Invalid policy configuration: refusing to start — AIGOV_TRUST_LAYER_FILE required for the hybrid-v1 policy profile".to_string()
            })?;
            verify_hybrid_policy(trust, raw, policy, now)
        }
    }
}

/// Environment-driven entry point for the loaders: reads the profile and its trust roots, then verifies.
pub fn verify_bundle_for_deployment(
    deployment_env: AIGovEnvironment,
    raw: &serde_json::Value,
    policy: &AIGovPolicyV1,
) -> Result<(), String> {
    let profile = policy_profile_from_env()?;
    let now = Utc::now();
    match profile {
        PolicyProfile::Classical => {
            let legacy = load_trust_store_from_env()?;
            if legacy.ed25519_pubkeys.is_empty() {
                return Err("Invalid policy configuration: refusing to start — AIGOV_POLICY_TRUST_ED25519_JSON required for signed policy verification".to_string());
            }
            verify_policy_bundle(
                deployment_env,
                profile,
                Some(&legacy),
                None,
                raw,
                policy,
                now,
            )
        }
        PolicyProfile::HybridV1 => {
            let trust = trust_layer_from_env()?;
            verify_policy_bundle(
                deployment_env,
                profile,
                None,
                trust.as_ref(),
                raw,
                policy,
                now,
            )
        }
    }
}
