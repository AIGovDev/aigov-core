//! Cryptographic Trust Layer: Rust implementation.
//!
//! Mirrors `python/aigov_py/crypto_trust.py` step for step. Both implementations must return the same
//! reason for every case in `contracts/crypto-trust/vectors.json`. The Ed25519 and ML-DSA-65 operations are
//! the project's existing ones (`ed25519-dalek` with `verify_strict`, `aws-lc-rs` for FIPS 204); this module
//! adds no cryptographic code.
//!
//! Format: `docs/security/CRYPTO_TRUST_FORMAT.md`. The verifier never trusts the envelope for key material;
//! the caller supplies a `TrustStore`.

use std::collections::{BTreeMap, BTreeSet};

use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_65_SIGNING};
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{DateTime, NaiveDateTime, Utc};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Map, Value};

use crate::canonical_json::{canonical_json_bytes, sha256_hex_bytes};
use crate::hybrid_export_signing::{ed25519_verify_strict, ml_dsa_65_verify};

pub const SCHEMA_ENVELOPE: &str = "aigov.signed.v2";
pub const SCHEMA_TRUST: &str = "aigov.crypto_trust.v2";
/// Tenant-scoped registry: every key names the tenants it may sign for. Introduced with explicit tenant binding;
/// v2 files carry no tenant binding and are refused for any tenant-bound decision.
pub const SCHEMA_TRUST_V3: &str = "aigov.crypto_trust.v3";
pub const DEFAULT_ALLOWED_PROFILES: &[&str] = &["hybrid-v1"];

/// Embedded copy of `contracts/crypto-trust/registry.json`. `tests/crypto_trust_vectors.rs` fails if they differ.
pub struct ProfileSpec {
    pub name: &'static str,
    pub signatures: &'static [&'static str],
    pub ed25519_public_len: usize,
    pub ml_dsa_65_public_len: usize,
    pub ed25519_signature_len: usize,
    pub ml_dsa_65_signature_len: usize,
}

pub const PROFILES: &[ProfileSpec] = &[ProfileSpec {
    name: "hybrid-v1",
    signatures: &["ed25519", "ml_dsa_65"],
    ed25519_public_len: 32,
    ml_dsa_65_public_len: 1952,
    ed25519_signature_len: 64,
    ml_dsa_65_signature_len: 3309,
}];

/// (purpose, registry domain). Domains are the exact signed prefixes, including the NUL terminator.
pub const PURPOSES: &[(&str, &str)] = &[
    ("policy_bundle", "aigov.policy_bundle.v4\0"),
    ("audit_export", "aigov.audit_export.v4\0"),
    ("hybrid_audit_export", "AIGOV-HYBRID-AUDIT-EXPORT-V1\0"),
    ("ledger_checkpoint", "aigov.ledger_checkpoint.v1\0"),
    ("evidence_manifest", "aigov.evidence_manifest.v1\0"),
    (
        "execution_authorization",
        "aigov.execution_authorization.v2\0",
    ),
    ("ledger_anchor", "aigov.ledger_anchor.v1\0"),
    ("registry_snapshot", "aigov.registry_snapshot.v1\0"),
    ("human_approval", "aigov.human_approval.v1\0"),
    (
        "authorization_revocation",
        "aigov.authorization_revocation.v1\0",
    ),
    ("approval_revocation", "aigov.approval_revocation.v1\0"),
    ("trust_manifest", "aigov.trust_manifest.v1\0"),
];

const ENVELOPE_FIELDS: &[&str] = &[
    "schema",
    "profile",
    "purpose",
    "domain",
    "issuer_id",
    "signer",
    "created_at_utc",
    "expires_at_utc",
    "policy_bundle_digest_sha256",
    "payload_digest_sha256",
    "kid_ed25519",
    "kid_ml_dsa_65",
    "signatures",
];
const TRUST_FILE_FIELDS: &[&str] = &["schema", "issuers"];
const TRUST_ISSUER_FIELDS: &[&str] = &["issuer_id", "keys"];
const TRUST_KEY_FIELDS: &[&str] = &[
    "profile",
    "ed25519_public_key_base64",
    "ml_dsa_65_public_key_base64",
    "purposes",
    "active_from_utc",
    "active_until_utc",
    "revoked_at_utc",
];

/// Refusal and acceptance reasons. The strings are part of the shared contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    Ok,
    Malformed,
    UnknownProfile,
    ProfileNotAllowed,
    UnknownPurpose,
    DomainMismatch,
    UnknownIssuer,
    KidMismatch,
    NoKeyForPurpose,
    KeyNotYetActive,
    KeyExpired,
    KeyRevoked,
    NotYetValid,
    SignatureExpired,
    PayloadDigestMismatch,
    PolicyDigestMismatch,
    SignatureMissing,
    Ed25519Invalid,
    MlDsa65Invalid,
}

impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::Ok => "ok",
            Reason::Malformed => "malformed",
            Reason::UnknownProfile => "unknown_profile",
            Reason::ProfileNotAllowed => "profile_not_allowed",
            Reason::UnknownPurpose => "unknown_purpose",
            Reason::DomainMismatch => "domain_mismatch",
            Reason::UnknownIssuer => "unknown_issuer",
            Reason::KidMismatch => "kid_mismatch",
            Reason::NoKeyForPurpose => "no_key_for_purpose",
            Reason::KeyNotYetActive => "key_not_yet_active",
            Reason::KeyExpired => "key_expired",
            Reason::KeyRevoked => "key_revoked",
            Reason::NotYetValid => "not_yet_valid",
            Reason::SignatureExpired => "signature_expired",
            Reason::PayloadDigestMismatch => "payload_digest_mismatch",
            Reason::PolicyDigestMismatch => "policy_digest_mismatch",
            Reason::SignatureMissing => "signature_missing",
            Reason::Ed25519Invalid => "ed25519_invalid",
            Reason::MlDsa65Invalid => "ml_dsa_65_invalid",
        }
    }
}

/// Error from trust-file loading and signing. Carries the same reason vocabulary as verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CryptoTrustError {
    pub reason: Reason,
    pub detail: String,
}

impl CryptoTrustError {
    fn new(reason: Reason, detail: impl Into<String>) -> Self {
        Self {
            reason,
            detail: detail.into(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct KeyRecord {
    pub profile: String,
    pub ed25519_public: Vec<u8>,
    pub ml_dsa_65_public: Vec<u8>,
    pub purposes: BTreeSet<String>,
    /// Tenants this key may sign for. `*` covers all tenants. Empty means no tenant binding (v2 registries).
    pub tenants: Vec<String>,
    pub active_from: DateTime<Utc>,
    pub active_until: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

impl KeyRecord {
    fn kid_ed25519(&self) -> String {
        sha256_hex_bytes(&self.ed25519_public)
    }
    fn kid_ml_dsa_65(&self) -> String {
        sha256_hex_bytes(&self.ml_dsa_65_public)
    }
}

#[derive(Debug, Clone, Default)]
pub struct TrustStore {
    issuers: BTreeMap<String, Vec<KeyRecord>>,
}

/// Internal: structural problem. Maps to `Reason::Malformed` at the top level.
#[derive(Debug)]
struct Malformed;
type Check<T> = Result<T, Malformed>;

fn is_label(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && s.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

fn has_exact_keys(map: &Map<String, Value>, fields: &[&str]) -> bool {
    map.len() == fields.len() && fields.iter().all(|f| map.contains_key(*f))
}

/// Strict canonical UTC timestamp: exactly `YYYY-MM-DDTHH:MM:SSZ` with ASCII digits and no leap second.
/// Deliberately does not trim or accept offsets, so it matches the Python reference byte for byte.
fn canonical_time(value: &Value) -> Check<DateTime<Utc>> {
    let s = value.as_str().ok_or(Malformed)?;
    let b = s.as_bytes();
    let pattern_ok = b.len() == 20
        && [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18]
            .iter()
            .all(|&i| b[i].is_ascii_digit())
        && b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b'T'
        && b[13] == b':'
        && b[16] == b':'
        && b[19] == b'Z';
    if !pattern_ok || &s[17..19] == "60" {
        return Err(Malformed);
    }
    NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%SZ")
        .map(|t| t.and_utc())
        .map_err(|_| Malformed)
}

fn digest_field(value: &Value) -> Check<&str> {
    let s = value.as_str().ok_or(Malformed)?;
    if s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        Ok(s)
    } else {
        Err(Malformed)
    }
}

/// Canonical standard base64 of exactly `len` bytes. Returns `Malformed` for anything else.
fn b64_exact(value: &Value, len: usize) -> Check<Vec<u8>> {
    let s = value.as_str().ok_or(Malformed)?;
    let raw = STANDARD.decode(s).map_err(|_| Malformed)?;
    if raw.len() != len || STANDARD.encode(&raw) != s {
        return Err(Malformed);
    }
    Ok(raw)
}

fn reject_unsupported_numbers(value: &Value) -> Check<()> {
    match value {
        Value::Number(n) if n.is_f64() => Err(Malformed),
        Value::Array(items) => items.iter().try_for_each(reject_unsupported_numbers),
        Value::Object(map) => map.values().try_for_each(reject_unsupported_numbers),
        _ => Ok(()),
    }
}

/// SHA-256 of the canonical JSON of a payload. Payloads follow the export number rules.
pub fn payload_digest(payload: &Value) -> Result<String, CryptoTrustError> {
    reject_unsupported_numbers(payload)
        .map_err(|_| CryptoTrustError::new(Reason::Malformed, "payload has unsupported numbers"))?;
    Ok(sha256_hex_bytes(&canonical_json_bytes(payload)))
}

fn domain_for(purpose: &str) -> Option<&'static str> {
    PURPOSES
        .iter()
        .find(|(p, _)| *p == purpose)
        .map(|(_, d)| *d)
}

fn profile_spec(name: &str) -> Option<&'static ProfileSpec> {
    PROFILES.iter().find(|p| p.name == name)
}

/// The bytes both signatures cover: the purpose domain, then canonical JSON of the envelope without `signatures`.
fn signed_message(envelope: &Map<String, Value>) -> Check<Vec<u8>> {
    let purpose = envelope
        .get("purpose")
        .and_then(Value::as_str)
        .ok_or(Malformed)?;
    let domain = domain_for(purpose).ok_or(Malformed)?;
    let body: Map<String, Value> = envelope
        .iter()
        .filter(|(k, _)| k.as_str() != "signatures")
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    Ok([
        domain.as_bytes(),
        canonical_json_bytes(&Value::Object(body)).as_slice(),
    ]
    .concat())
}

/// Strict trust file (`aigov.crypto_trust.v2`). Unknown fields, profiles and purposes are refused.
pub fn load_trust(document: &Value) -> Result<TrustStore, CryptoTrustError> {
    let doc = document
        .as_object()
        .filter(|m| has_exact_keys(m, TRUST_FILE_FIELDS))
        .ok_or_else(|| CryptoTrustError::new(Reason::Malformed, "trust file schema"))?;
    let v3 = match doc["schema"].as_str() {
        Some(SCHEMA_TRUST) => false,
        Some(SCHEMA_TRUST_V3) => true,
        _ => {
            return Err(CryptoTrustError::new(
                Reason::Malformed,
                "trust file schema",
            ))
        }
    };
    let issuers = doc["issuers"]
        .as_array()
        .ok_or_else(|| CryptoTrustError::new(Reason::Malformed, "issuers must be a list"))?;
    let mut store = TrustStore::default();
    for issuer in issuers {
        let issuer = issuer
            .as_object()
            .filter(|m| has_exact_keys(m, TRUST_ISSUER_FIELDS))
            .ok_or_else(|| CryptoTrustError::new(Reason::Malformed, "issuer entry"))?;
        let issuer_id = issuer["issuer_id"]
            .as_str()
            .filter(|s| is_label(s))
            .ok_or_else(|| CryptoTrustError::new(Reason::Malformed, "issuer identifier"))?;
        if store.issuers.contains_key(issuer_id) {
            return Err(CryptoTrustError::new(
                Reason::Malformed,
                "issuer identifier",
            ));
        }
        let keys = issuer["keys"]
            .as_array()
            .ok_or_else(|| CryptoTrustError::new(Reason::Malformed, "keys must be a list"))?;
        let mut records = Vec::with_capacity(keys.len());
        for key in keys {
            records.push(parse_key_record(key, v3)?);
        }
        let mut ed_seen = BTreeSet::new();
        let mut ml_seen = BTreeSet::new();
        for r in &records {
            if !ed_seen.insert(r.ed25519_public.clone())
                || !ml_seen.insert(r.ml_dsa_65_public.clone())
            {
                return Err(CryptoTrustError::new(
                    Reason::Malformed,
                    "duplicate component key in issuer",
                ));
            }
        }
        store.issuers.insert(issuer_id.to_string(), records);
    }
    Ok(store)
}

/// Tenant binding of a v3 key: a non-empty list of distinct labels, or exactly `*`. Ambiguous lists are refused.
fn parse_tenants(value: &Value) -> Result<Vec<String>, CryptoTrustError> {
    let bad = |d: &str| CryptoTrustError::new(Reason::Malformed, d.to_string());
    let items = value
        .as_array()
        .ok_or_else(|| bad("tenants must be a list"))?;
    if items.is_empty() {
        return Err(bad(
            "tenants must not be empty (a key without tenant binding is refused)",
        ));
    }
    let mut out: Vec<String> = Vec::with_capacity(items.len());
    for item in items {
        let t = item
            .as_str()
            .ok_or_else(|| bad("tenant must be a string"))?;
        if t != "*" && !is_label(t) {
            return Err(bad("tenant must be a printable label or *"));
        }
        if out.iter().any(|x| x == t) {
            return Err(bad("duplicate tenant in key binding"));
        }
        out.push(t.to_string());
    }
    if out.iter().any(|t| t == "*") && out.len() > 1 {
        return Err(bad(
            "* cannot be combined with named tenants (ambiguous binding)",
        ));
    }
    Ok(out)
}

fn parse_key_record(key: &Value, v3: bool) -> Result<KeyRecord, CryptoTrustError> {
    let expected: Vec<&str> = if v3 {
        TRUST_KEY_FIELDS
            .iter()
            .copied()
            .chain(std::iter::once("tenants"))
            .collect()
    } else {
        TRUST_KEY_FIELDS.to_vec()
    };
    let key = key
        .as_object()
        .filter(|m| m.len() == expected.len() && expected.iter().all(|f| m.contains_key(*f)))
        .ok_or_else(|| CryptoTrustError::new(Reason::Malformed, "key entry fields"))?;
    let tenants = if v3 {
        parse_tenants(&key["tenants"])?
    } else {
        Vec::new()
    };
    let profile = key["profile"]
        .as_str()
        .ok_or_else(|| CryptoTrustError::new(Reason::UnknownProfile, "profile"))?;
    let spec = profile_spec(profile)
        .ok_or_else(|| CryptoTrustError::new(Reason::UnknownProfile, profile))?;
    let purposes = key["purposes"]
        .as_array()
        .filter(|a| !a.is_empty())
        .ok_or_else(|| {
            CryptoTrustError::new(Reason::Malformed, "purposes must be a non-empty list")
        })?;
    // Shape and duplicates are checked before names, matching the Python reference.
    let names: Vec<&str> = purposes
        .iter()
        .map(|p| {
            p.as_str()
                .ok_or_else(|| CryptoTrustError::new(Reason::Malformed, "purpose must be a string"))
        })
        .collect::<Result<_, _>>()?;
    let set: BTreeSet<&str> = names.iter().copied().collect();
    if set.len() != names.len() {
        return Err(CryptoTrustError::new(
            Reason::Malformed,
            "duplicate purpose",
        ));
    }
    if let Some(unknown) = names.iter().find(|p| domain_for(p).is_none()) {
        return Err(CryptoTrustError::new(Reason::UnknownPurpose, *unknown));
    }
    let set: BTreeSet<String> = names.iter().map(|p| p.to_string()).collect();
    let bad = |what: &str| CryptoTrustError::new(Reason::Malformed, what.to_string());
    let ed = b64_exact(&key["ed25519_public_key_base64"], spec.ed25519_public_len)
        .map_err(|_| bad("ed25519 public key"))?;
    let ml = b64_exact(
        &key["ml_dsa_65_public_key_base64"],
        spec.ml_dsa_65_public_len,
    )
    .map_err(|_| bad("ML-DSA-65 public key"))?;
    let time = |v: &Value| canonical_time(v).map_err(|_| bad("timestamp"));
    let active_from = time(&key["active_from_utc"])?;
    let active_until = match &key["active_until_utc"] {
        Value::Null => None,
        v => Some(time(v)?),
    };
    let revoked_at = match &key["revoked_at_utc"] {
        Value::Null => None,
        v => Some(time(v)?),
    };
    Ok(KeyRecord {
        profile: profile.to_string(),
        ed25519_public: ed,
        ml_dsa_65_public: ml,
        purposes: set,
        tenants,
        active_from,
        active_until,
        revoked_at,
    })
}

/// The key record an envelope names (issuer, and the key identifiers it carries), if the registry holds it.
pub fn key_for_envelope<'a>(trust: &'a TrustStore, envelope: &Value) -> Option<&'a KeyRecord> {
    let issuer = envelope.get("issuer_id")?.as_str()?;
    let ed = envelope.get("kid_ed25519")?.as_str()?;
    let ml = envelope.get("kid_ml_dsa_65")?.as_str()?;
    trust
        .issuers
        .get(issuer)?
        .iter()
        .find(|r| r.kid_ed25519() == ed && r.kid_ml_dsa_65() == ml)
}

/// Tenant-scope check. A key covers a bundle only when its binding names every tenant the bundle selects
/// (`*` covers all). Fails closed on an unbound key (v2) and on a bundle that names no tenant.
pub fn key_covers_tenants(key: &KeyRecord, bundle_tenants: &[String]) -> Result<(), String> {
    if key.tenants.is_empty() {
        return Err(
            "signing key has no tenant binding; tenant-bound bundles refuse it".to_string(),
        );
    }
    if bundle_tenants.is_empty() {
        return Err(
            "bundle names no tenant; a tenant-bound bundle must name its tenants".to_string(),
        );
    }
    if key.tenants.iter().any(|t| t == "*") {
        return Ok(());
    }
    for t in bundle_tenants {
        if !key.tenants.iter().any(|k| k == t) {
            return Err(format!("signing key is not bound to tenant {t}"));
        }
    }
    Ok(())
}

/// Verify one envelope. Returns the reason; `Reason::Ok` only when every required signature verified.
/// Checks run in the order of `docs/security/CRYPTO_TRUST_FORMAT.md` section 5.
pub fn verify_envelope(
    envelope: &Value,
    payload: &Value,
    trust: &TrustStore,
    now: DateTime<Utc>,
    allowed_profiles: &[&str],
    policy_bundle_digest: Option<&str>,
) -> Reason {
    verify_envelope_with_key_time(
        envelope,
        payload,
        trust,
        now,
        allowed_profiles,
        policy_bundle_digest,
        None,
    )
}

/// As `verify_envelope`, with the key window (active_from, active_until, revoked_at) evaluated at `key_time`
/// when given, and otherwise at the envelope's creation time. A runtime verifier passes its own clock: the
/// creation time is signer-supplied and cannot establish key validity at use.
pub fn verify_envelope_with_key_time(
    envelope: &Value,
    payload: &Value,
    trust: &TrustStore,
    now: DateTime<Utc>,
    allowed_profiles: &[&str],
    policy_bundle_digest: Option<&str>,
    key_time: Option<DateTime<Utc>>,
) -> Reason {
    verify_inner(
        envelope,
        payload,
        trust,
        now,
        allowed_profiles,
        policy_bundle_digest,
        key_time,
    )
    .unwrap_or(Reason::Malformed)
}

fn verify_inner(
    envelope: &Value,
    payload: &Value,
    trust: &TrustStore,
    now: DateTime<Utc>,
    allowed_profiles: &[&str],
    policy_bundle_digest: Option<&str>,
    key_time: Option<DateTime<Utc>>,
) -> Check<Reason> {
    // 1. structure
    let env = envelope.as_object().ok_or(Malformed)?;
    if !has_exact_keys(env, ENVELOPE_FIELDS) || env["schema"].as_str() != Some(SCHEMA_ENVELOPE) {
        return Err(Malformed);
    }
    let sigs = env["signatures"].as_object().ok_or(Malformed)?;

    // 2. profile
    let profile = match env["profile"].as_str().and_then(profile_spec) {
        Some(spec) => spec,
        None => return Ok(Reason::UnknownProfile),
    };
    if !allowed_profiles.contains(&profile.name) {
        return Ok(Reason::ProfileNotAllowed);
    }

    // 3. purpose and domain
    let purpose = match env["purpose"].as_str().filter(|p| domain_for(p).is_some()) {
        Some(p) => p,
        None => return Ok(Reason::UnknownPurpose),
    };
    if env["domain"].as_str() != domain_for(purpose) {
        return Ok(Reason::DomainMismatch);
    }
    let issuer_id = env["issuer_id"].as_str().ok_or(Malformed)?;
    env["signer"]
        .as_str()
        .filter(|s| is_label(s))
        .ok_or(Malformed)?;

    // 4. canonical times and digests
    let created = canonical_time(&env["created_at_utc"])?;
    let expires = match &env["expires_at_utc"] {
        Value::Null => None,
        v => Some(canonical_time(v)?),
    };
    if let Some(e) = expires {
        if e <= created {
            return Err(Malformed);
        }
    }
    let payload_sha = digest_field(&env["payload_digest_sha256"])?;
    let kid_ed = digest_field(&env["kid_ed25519"])?;
    let kid_ml = digest_field(&env["kid_ml_dsa_65"])?;
    let bundle_sha = match &env["policy_bundle_digest_sha256"] {
        Value::Null => None,
        v => Some(digest_field(v)?),
    };
    if purpose == "policy_bundle" && bundle_sha.is_none() {
        return Err(Malformed);
    }

    // 5. time
    if created > now {
        return Ok(Reason::NotYetValid);
    }
    if let Some(e) = expires {
        if e <= now {
            return Ok(Reason::SignatureExpired);
        }
    }

    // 6. bundle binding
    if let Some(bundle) = bundle_sha {
        if Some(bundle) != policy_bundle_digest {
            return Ok(Reason::PolicyDigestMismatch);
        }
    }

    // 7. payload binding
    let expected_payload = payload_digest(payload).map_err(|_| Malformed)?;
    if payload_sha != expected_payload {
        return Ok(Reason::PayloadDigestMismatch);
    }

    // 8. issuer and key
    let records = match trust.issuers.get(issuer_id) {
        Some(r) => r,
        None => return Ok(Reason::UnknownIssuer),
    };
    let record = match records
        .iter()
        .find(|r| r.kid_ed25519() == kid_ed && r.kid_ml_dsa_65() == kid_ml)
    {
        Some(r) => r,
        None => return Ok(Reason::KidMismatch),
    };
    if record.profile != profile.name {
        return Ok(Reason::KidMismatch);
    }
    if !record.purposes.contains(purpose) {
        return Ok(Reason::NoKeyForPurpose);
    }
    // The key must have been valid when the envelope was created (see the format document, section 5).
    let key_at = key_time.unwrap_or(created);
    if key_at < record.active_from {
        return Ok(Reason::KeyNotYetActive);
    }
    if record.active_until.is_some_and(|until| key_at >= until) {
        return Ok(Reason::KeyExpired);
    }
    if record.revoked_at.is_some_and(|revoked| key_at >= revoked) {
        return Ok(Reason::KeyRevoked);
    }

    // 9. signatures: exactly the profile's set, each verified
    if !sigs
        .keys()
        .all(|k| profile.signatures.contains(&k.as_str()))
    {
        return Err(Malformed);
    }
    if sigs.len() != profile.signatures.len() {
        return Ok(Reason::SignatureMissing);
    }
    let message = signed_message(env)?;
    let ed_sig = match b64_exact(&sigs["ed25519"], profile.ed25519_signature_len) {
        Ok(s) => s,
        Err(_) => return Ok(Reason::Ed25519Invalid),
    };
    if ed25519_verify_strict(&record.ed25519_public, &message, &ed_sig).is_err() {
        return Ok(Reason::Ed25519Invalid);
    }
    let ml_sig = match b64_exact(&sigs["ml_dsa_65"], profile.ml_dsa_65_signature_len) {
        Ok(s) => s,
        Err(_) => return Ok(Reason::MlDsa65Invalid),
    };
    if ml_dsa_65_verify(&record.ml_dsa_65_public, &message, &ml_sig).is_err() {
        return Ok(Reason::MlDsa65Invalid);
    }
    Ok(Reason::Ok)
}

/// Public keys for an Ed25519 and an ML-DSA-65 seed (raw bytes).
pub fn public_keys_for_seeds(
    ed25519_seed: &[u8; 32],
    ml_dsa_65_seed: &[u8; 32],
) -> Result<(Vec<u8>, Vec<u8>), CryptoTrustError> {
    let ed = SigningKey::from_bytes(ed25519_seed)
        .verifying_key()
        .as_bytes()
        .to_vec();
    let ml = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, ml_dsa_65_seed)
        .map_err(|_| CryptoTrustError::new(Reason::NoKeyForPurpose, "invalid ML-DSA-65 seed"))?;
    Ok((ed, ml.public_key().as_ref().to_vec()))
}

pub struct SignRequest<'a> {
    pub purpose: &'a str,
    pub issuer_id: &'a str,
    pub signer: &'a str,
    pub created_at_utc: &'a str,
    pub expires_at_utc: Option<&'a str>,
    pub payload: &'a Value,
    pub ed25519_seed: &'a [u8; 32],
    pub ml_dsa_65_seed: &'a [u8; 32],
    pub trust: &'a TrustStore,
    pub now: DateTime<Utc>,
    pub profile: &'a str,
    pub policy_bundle_digest: Option<&'a str>,
}

/// Sign a payload for a purpose. Refuses unless the key pair is trusted for the issuer and profile, scoped to the
/// purpose, and valid at the envelope creation time. The produced envelope is verified before it is returned.
pub fn sign_envelope(req: &SignRequest) -> Result<Value, CryptoTrustError> {
    let fail = |r: Reason, d: &str| CryptoTrustError::new(r, d.to_string());
    if domain_for(req.purpose).is_none() {
        return Err(CryptoTrustError::new(Reason::UnknownPurpose, req.purpose));
    }
    let profile = profile_spec(req.profile)
        .ok_or_else(|| CryptoTrustError::new(Reason::UnknownProfile, req.profile))?;
    if !is_label(req.signer) {
        return Err(fail(Reason::Malformed, "signer label"));
    }
    let (ed_pub, ml_pub) = public_keys_for_seeds(req.ed25519_seed, req.ml_dsa_65_seed)?;
    let record = req
        .trust
        .issuers
        .get(req.issuer_id)
        .and_then(|rs| {
            rs.iter()
                .find(|r| r.ed25519_public == ed_pub && r.ml_dsa_65_public == ml_pub)
        })
        .filter(|r| r.profile == profile.name)
        .ok_or_else(|| {
            fail(
                Reason::NoKeyForPurpose,
                "key pair is not in the trust store for this issuer and profile",
            )
        })?;
    if !record.purposes.contains(req.purpose) {
        return Err(fail(
            Reason::NoKeyForPurpose,
            "key is not scoped to this purpose",
        ));
    }
    let created_value = Value::String(req.created_at_utc.to_string());
    let created = canonical_time(&created_value)
        .map_err(|_| fail(Reason::Malformed, "created_at_utc must be canonical UTC"))?;
    if created < record.active_from {
        return Err(fail(
            Reason::KeyNotYetActive,
            "key is not yet active at the envelope creation time",
        ));
    }
    if record.active_until.is_some_and(|until| created >= until) {
        return Err(fail(
            Reason::KeyExpired,
            "key had expired at the envelope creation time",
        ));
    }
    if record.revoked_at.is_some_and(|revoked| created >= revoked) {
        return Err(fail(
            Reason::KeyRevoked,
            "key was revoked at or before the envelope creation time",
        ));
    }
    let payload_sha = payload_digest(req.payload)?;
    let mut env = Map::new();
    env.insert("schema".into(), SCHEMA_ENVELOPE.into());
    env.insert("profile".into(), profile.name.into());
    env.insert("purpose".into(), req.purpose.into());
    env.insert(
        "domain".into(),
        domain_for(req.purpose).unwrap_or_default().into(),
    );
    env.insert("issuer_id".into(), req.issuer_id.into());
    env.insert("signer".into(), req.signer.into());
    env.insert("created_at_utc".into(), req.created_at_utc.into());
    env.insert(
        "expires_at_utc".into(),
        req.expires_at_utc.map_or(Value::Null, |e| e.into()),
    );
    env.insert(
        "policy_bundle_digest_sha256".into(),
        req.policy_bundle_digest.map_or(Value::Null, |d| d.into()),
    );
    env.insert("payload_digest_sha256".into(), payload_sha.into());
    env.insert("kid_ed25519".into(), sha256_hex_bytes(&ed_pub).into());
    env.insert("kid_ml_dsa_65".into(), sha256_hex_bytes(&ml_pub).into());
    let message = signed_message(&env).map_err(|_| fail(Reason::Malformed, "envelope"))?;
    let ed_sig = SigningKey::from_bytes(req.ed25519_seed)
        .sign(&message)
        .to_bytes();
    let ml = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, req.ml_dsa_65_seed)
        .map_err(|_| fail(Reason::NoKeyForPurpose, "invalid ML-DSA-65 seed"))?;
    let mut ml_sig = vec![0; ML_DSA_65_SIGNING.signature_len()];
    let len = ml
        .sign(&message, &mut ml_sig)
        .map_err(|_| fail(Reason::MlDsa65Invalid, "ML-DSA-65 signing failed"))?;
    ml_sig.truncate(len);
    let mut sigs = Map::new();
    sigs.insert("ed25519".into(), STANDARD.encode(ed_sig).into());
    sigs.insert("ml_dsa_65".into(), STANDARD.encode(ml_sig).into());
    env.insert("signatures".into(), Value::Object(sigs));
    let envelope = Value::Object(env);
    let verdict = verify_envelope(
        &envelope,
        req.payload,
        req.trust,
        req.now,
        &[profile.name],
        req.policy_bundle_digest,
    );
    if verdict != Reason::Ok {
        return Err(CryptoTrustError::new(
            verdict,
            "the produced envelope did not verify",
        ));
    }
    Ok(envelope)
}
