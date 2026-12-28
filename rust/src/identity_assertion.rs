//! Verified human identity for the approval path.
//!
//! A human approver is identified by the verified (issuer, subject) pair of their identity provider. The Compliance Engine
//! authenticates the human and forwards an assertion of that pair, signed by its identity-gateway key. Core verifies the
//! assertion itself and maps the pair to a principal through its own binding registry. Core never trusts an identity header,
//! a request field, or a role claimed by the gateway: the assertion only names who the human is, and the binding decides what
//! that human may do. The approval signature is checked separately, against the signer the binding names.
//!
//! Configuration (server environment, read at request time):
//! - `AIGOV_IDENTITY_KEYS_JSON`: `[{"key_id","ed25519_public_key_base64","tenants":["tenant"|"*"]}]`, the gateway keys trusted to
//!   assert identities, each scoped to tenants.
//! - `AIGOV_HUMAN_BINDINGS_JSON`: `[{"issuer","subject","tenant","principal","signer_issuer_id"}]`, the explicit registration
//!   of a human as a Core approver of one tenant, signing with one trust-registry issuer.
//!
//! A missing or malformed configuration fails closed. Unknown keys, bad signatures, wrong audience, expired or over-long
//! assertions, tenant mismatches and unbound humans are all refused.

use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::Value;
use std::collections::BTreeMap;

pub const AUDIENCE: &str = "aigov-core";
const DOMAIN: &[u8] = b"aigov-identity-assertion-v1\n";
const MAX_LIFETIME_SECONDS: i64 = 600;
const CLOCK_SKEW_SECONDS: i64 = 60;

pub struct IdentityKey {
    pub key_id: String,
    pub verifying: VerifyingKey,
    pub tenants: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Binding {
    pub issuer: String,
    pub subject: String,
    pub tenant: String,
    pub principal: String,
    pub signer_issuer_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub issuer: String,
    pub subject: String,
    pub tenant: String,
}

/// The action an assertion must be bound to: tool, argument binding, and the tenant of the calling transport.
pub struct Expect<'a> {
    pub now: DateTime<Utc>,
    pub tenant: &'a str,
    pub tool_name: &'a str,
    pub args_binding_hash: &'a str,
}

/// The tool an approval-revocation assertion names.
pub const REVOCATION_TOOL: &str = "approval_revocation";

/// The argument binding of an approval-revocation assertion: the SHA-256 of the canonical JSON of {"approval_id": id}.
/// Compliance Engine computes the same value; it does not depend on the promotion arguments.
pub fn revocation_binding(approval_id: &str) -> String {
    use sha2::{Digest, Sha256};
    let v = serde_json::json!({ "approval_id": approval_id });
    hex::encode(Sha256::digest(canonical(&v).as_bytes()))
}

/// Canonical JSON for signing: object keys sorted at every level, no insignificant whitespace.
pub fn canonical(v: &Value) -> String {
    match v {
        Value::Object(m) => {
            let sorted: BTreeMap<&String, &Value> = m.iter().collect();
            let parts: Vec<String> = sorted
                .iter()
                .map(|(k, v)| format!("{}:{}", serde_json::to_string(k).unwrap_or_default(), canonical(v)))
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        Value::Array(a) => format!("[{}]", a.iter().map(canonical).collect::<Vec<_>>().join(",")),
        other => other.to_string(),
    }
}

/// The exact bytes an identity gateway signs for a claims object.
pub fn signing_input(claims: &Value) -> Vec<u8> {
    let mut out = DOMAIN.to_vec();
    out.extend_from_slice(canonical(claims).as_bytes());
    out
}

pub fn load_keys(raw: &str) -> Result<Vec<IdentityKey>, String> {
    let entries: Vec<Value> = serde_json::from_str(raw).map_err(|e| format!("AIGOV_IDENTITY_KEYS_JSON: {e}"))?;
    entries
        .iter()
        .map(|e| {
            let key_id = e["key_id"].as_str().filter(|s| !s.is_empty()).ok_or("identity key: key_id missing")?;
            let bytes = STANDARD.decode(e["ed25519_public_key_base64"].as_str().unwrap_or_default()).map_err(|_| "identity key: bad base64")?;
            let arr: [u8; 32] = bytes.as_slice().try_into().map_err(|_| "identity key: not 32 bytes")?;
            let verifying = VerifyingKey::from_bytes(&arr).map_err(|_| "identity key: not a valid Ed25519 key")?;
            let tenants: Vec<String> = e["tenants"]
                .as_array()
                .ok_or("identity key: tenants missing")?
                .iter()
                .filter_map(|t| t.as_str().map(str::to_string))
                .collect();
            if tenants.is_empty() {
                return Err("identity key: a key must be scoped to at least one tenant".to_string());
            }
            Ok(IdentityKey { key_id: key_id.to_string(), verifying, tenants })
        })
        .collect()
}

pub fn load_bindings(raw: &str) -> Result<Vec<Binding>, String> {
    let entries: Vec<Value> = serde_json::from_str(raw).map_err(|e| format!("AIGOV_HUMAN_BINDINGS_JSON: {e}"))?;
    entries
        .iter()
        .map(|e| {
            let field = |n: &str| e[n].as_str().filter(|s| !s.is_empty()).map(str::to_string).ok_or(format!("binding: {n} missing"));
            Ok(Binding {
                issuer: field("issuer")?,
                subject: field("subject")?,
                tenant: field("tenant")?,
                principal: field("principal")?,
                signer_issuer_id: field("signer_issuer_id")?,
            })
        })
        .collect()
}

/// The binding registered for a verified (issuer, subject) pair. Exactly one, or none: an ambiguous registry fails closed.
pub fn binding_for<'a>(bindings: &'a [Binding], issuer: &str, subject: &str) -> Result<Option<&'a Binding>, String> {
    let matches: Vec<&Binding> = bindings.iter().filter(|b| b.issuer == issuer && b.subject == subject).collect();
    match matches.len() {
        0 => Ok(None),
        1 => Ok(Some(matches[0])),
        _ => Err("binding: ambiguous registration".to_string()),
    }
}

fn parse_time(s: &str) -> Result<DateTime<Utc>, String> {
    DateTime::parse_from_rfc3339(s).map(|t| t.with_timezone(&Utc)).map_err(|_| "identity: bad_timestamp".to_string())
}

/// Verifies an identity assertion of the form `{"key_id","signature","claims":{iss,sub,aud,tenant,tool_name,args_binding_hash,iat,exp}}`.
pub fn verify(assertion: &Value, keys: &[IdentityKey], e: &Expect) -> Result<Verified, String> {
    let claims = assertion.get("claims").filter(|c| c.is_object()).ok_or("identity: claims missing")?;
    let key_id = assertion["key_id"].as_str().ok_or("identity: key_id missing")?;
    let key = keys.iter().find(|k| k.key_id == key_id).ok_or("identity: untrusted_key")?;
    if !key.tenants.iter().any(|t| t == "*" || t == e.tenant) {
        return Err("identity: key_not_scoped_to_tenant".to_string());
    }
    let sig_bytes = STANDARD.decode(assertion["signature"].as_str().unwrap_or_default()).map_err(|_| "identity: malformed_signature")?;
    let sig = Signature::from_slice(&sig_bytes).map_err(|_| "identity: malformed_signature".to_string())?;
    key.verifying
        .verify_strict(&signing_input(claims), &sig)
        .map_err(|_| "identity: bad_signature".to_string())?;

    if claims["aud"].as_str() != Some(AUDIENCE) {
        return Err("identity: audience_mismatch".to_string());
    }
    if claims["tenant"].as_str() != Some(e.tenant) {
        return Err("identity: tenant_mismatch".to_string());
    }
    if claims["tool_name"].as_str() != Some(e.tool_name) {
        return Err("identity: action_mismatch".to_string());
    }
    if claims["args_binding_hash"].as_str() != Some(e.args_binding_hash) {
        return Err("identity: argument_mismatch".to_string());
    }
    let iat = parse_time(claims["iat"].as_str().unwrap_or_default())?;
    let exp = parse_time(claims["exp"].as_str().unwrap_or_default())?;
    if iat > e.now + Duration::seconds(CLOCK_SKEW_SECONDS) {
        return Err("identity: not_yet_valid".to_string());
    }
    if e.now >= exp {
        return Err("identity: expired".to_string());
    }
    if (exp - iat).num_seconds() > MAX_LIFETIME_SECONDS {
        return Err("identity: lifetime_too_long".to_string());
    }
    let issuer = claims["iss"].as_str().filter(|s| !s.is_empty()).ok_or("identity: issuer missing")?;
    let subject = claims["sub"].as_str().filter(|s| !s.is_empty()).ok_or("identity: subject missing")?;
    Ok(Verified { issuer: issuer.to_string(), subject: subject.to_string(), tenant: e.tenant.to_string() })
}

#[cfg(test)]
mod canonical_vector_tests {
    use super::canonical;
    use serde_json::Value;

    /// The shared vectors (contracts/identity-assertion/canonical_vectors.json). Compliance Engine checks the same file.
    #[test]
    fn matches_the_shared_canonical_vectors() {
        let doc: Value = serde_json::from_str(include_str!("../../contracts/identity-assertion/canonical_vectors.json")).unwrap();
        for v in doc["vectors"].as_array().unwrap() {
            assert_eq!(canonical(&v["input"]), v["canonical"].as_str().unwrap(), "vector {}", v["name"]);
        }
    }
}
