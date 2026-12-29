//! Identity assertions from the Compliance Engine identity gateway (the authenticated-human attestation that precedes a human approval).
//!
//! An assertion attests WHO authenticated, for which tenant and tool, and bound to which arguments. It grants no execution authority:
//! authority comes only from a hybrid-signed approval and authorization verified elsewhere (`authorization_hybrid`,
//! `pg_authorization`). Core verifies every field itself and trusts none of the gateway's claims without verification.
//!
//! Wire form: `{"key_id": "...", "claims": {...}, "signature": "<base64 Ed25519 over DOMAIN || canonical(claims)>"}`.
//! Canonical form: `canonical_json_bytes` (keys sorted at every level, compact). Domain separation: the fixed prefix [`DOMAIN`].
//!
//! Trust: a dedicated gateway trust document (`AIGOV_IDENTITY_GATEWAY_TRUST_FILE`, schema [`TRUST_SCHEMA`]). It is a separate
//! trust root from the cryptographic trust layer on purpose: an identity-gateway key attests authentication and has no purpose in
//! authorization, so it does not belong among the purposes that the hybrid trust layer signs. Each key is bound to its issuer and
//! to an explicit tenant list, has a validity window, and may be revoked. Historical checks use the time they are given.

use crate::canonical_json::canonical_json_bytes;
use crate::hybrid_export_signing::ed25519_verify_strict;
use chrono::{DateTime, NaiveDateTime, Utc};
use serde_json::Value;
use std::collections::HashSet;

pub const DOMAIN: &[u8] = b"aigov-identity-assertion-v1\n";
pub const AUDIENCE: &str = "aigov-core";
pub const TRUST_SCHEMA: &str = "aigov.identity_gateway_trust.v1";
/// Longest lifetime an assertion may declare (`exp - iat`).
pub const MAX_TTL_SECONDS: i64 = 300;
/// Clock skew tolerated between the gateway and Core, in seconds.
pub const MAX_SKEW_SECONDS: i64 = 30;
const TIME_FORMAT: &str = "%Y-%m-%dT%H:%M:%SZ";

/// Why an assertion was refused. The public error code is always `IDENTITY_INVALID`; the reason is for operators and tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    Malformed,
    UnknownKey,
    KeyNotYetActive,
    KeyExpired,
    KeyRevoked,
    KeyNotForTenant,
    BadSignature,
    Audience,
    Tenant,
    Tool,
    ArgumentsBinding,
    TimeFormat,
    NotYetValid,
    Expired,
    TtlTooLong,
}

impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::Malformed => "malformed",
            Reason::UnknownKey => "unknown_key",
            Reason::KeyNotYetActive => "key_not_yet_active",
            Reason::KeyExpired => "key_expired",
            Reason::KeyRevoked => "key_revoked",
            Reason::KeyNotForTenant => "key_not_for_tenant",
            Reason::BadSignature => "bad_signature",
            Reason::Audience => "audience_mismatch",
            Reason::Tenant => "tenant_mismatch",
            Reason::Tool => "tool_mismatch",
            Reason::ArgumentsBinding => "arguments_binding_mismatch",
            Reason::TimeFormat => "time_format",
            Reason::NotYetValid => "not_yet_valid",
            Reason::Expired => "expired",
            Reason::TtlTooLong => "ttl_too_long",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal(pub Reason);

/// One gateway key and the conditions under which it may attest.
#[derive(Debug, Clone)]
pub struct GatewayKey {
    pub key_id: String,
    pub issuer: String,
    pub public_key: [u8; 32],
    pub tenants: HashSet<String>,
    pub active_from: DateTime<Utc>,
    pub active_until: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Default)]
pub struct GatewayTrust {
    keys: Vec<GatewayKey>,
}

/// The binding the caller requires. Every field must match the assertion exactly.
pub struct Expect<'a> {
    pub tenant: &'a str,
    pub tool: &'a str,
    pub args_binding_hash: &'a str,
}

/// The attested identity, returned only after every check passed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub key_id: String,
    pub issuer: String,
    pub subject: String,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

fn parse_utc(s: &str) -> Result<DateTime<Utc>, String> {
    let naive = NaiveDateTime::parse_from_str(s, TIME_FORMAT).map_err(|e| format!("{s}: {e}"))?;
    // chrono accepts a leap second (`:60`); the canonical form does not.
    if s.contains(":60Z") || naive.format(TIME_FORMAT).to_string() != s {
        return Err(format!("{s}: not the canonical UTC form"));
    }
    Ok(naive.and_utc())
}

impl GatewayTrust {
    /// Parses a trust document. Every key must name an issuer, at least one tenant, a 32-byte Ed25519 public key and a canonical
    /// validity window. A duplicate key id, or a window that ends before it starts, refuses the whole document (fail closed).
    pub fn load(doc: &Value) -> Result<Self, String> {
        if doc.get("schema").and_then(Value::as_str) != Some(TRUST_SCHEMA) {
            return Err(format!("trust document schema must be {TRUST_SCHEMA}"));
        }
        let entries = doc.get("keys").and_then(Value::as_array).ok_or("trust document has no keys array")?;
        let mut keys: Vec<GatewayKey> = Vec::new();
        for e in entries {
            let key_id = e.get("key_id").and_then(Value::as_str).filter(|s| !s.is_empty()).ok_or("key_id missing")?.to_string();
            if keys.iter().any(|k| k.key_id == key_id) {
                return Err(format!("duplicate key_id {key_id}"));
            }
            let issuer = e.get("issuer").and_then(Value::as_str).filter(|s| !s.is_empty()).ok_or("issuer missing")?.to_string();
            let raw = base64_decode(e.get("ed25519_public_key_base64").and_then(Value::as_str).ok_or("public key missing")?)?;
            let public_key: [u8; 32] = raw.as_slice().try_into().map_err(|_| "public key must be 32 bytes".to_string())?;
            let tenants: HashSet<String> = e
                .get("tenants")
                .and_then(Value::as_array)
                .ok_or("tenants missing")?
                .iter()
                .map(|t| t.as_str().filter(|s| !s.is_empty()).map(str::to_string).ok_or("tenant must be a non-empty string"))
                .collect::<Result<_, _>>()?;
            if tenants.is_empty() {
                return Err(format!("key {key_id} must name at least one tenant"));
            }
            let active_from = parse_utc(e.get("active_from_utc").and_then(Value::as_str).ok_or("active_from_utc missing")?)?;
            let active_until = match e.get("active_until_utc") {
                None | Some(Value::Null) => None,
                Some(v) => Some(parse_utc(v.as_str().ok_or("active_until_utc must be a string")?)?),
            };
            let revoked_at = match e.get("revoked_at_utc") {
                None | Some(Value::Null) => None,
                Some(v) => Some(parse_utc(v.as_str().ok_or("revoked_at_utc must be a string")?)?),
            };
            if active_until.is_some_and(|u| u <= active_from) {
                return Err(format!("key {key_id}: active_until_utc must be after active_from_utc"));
            }
            keys.push(GatewayKey { key_id, issuer, public_key, tenants, active_from, active_until, revoked_at });
        }
        Ok(GatewayTrust { keys })
    }

    fn key(&self, key_id: &str) -> Option<&GatewayKey> {
        self.keys.iter().find(|k| k.key_id == key_id)
    }
}

fn base64_decode(s: &str) -> Result<Vec<u8>, String> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    STANDARD.decode(s.trim()).map_err(|_| "not standard base64".to_string())
}

/// The bytes the gateway signs: the domain prefix followed by the canonical claims.
pub fn signing_input(claims: &Value) -> Result<Vec<u8>, String> {
    let mut out = DOMAIN.to_vec();
    out.extend_from_slice(&canonical_json_bytes(claims));
    Ok(out)
}

fn text<'a>(claims: &'a Value, field: &str) -> Result<&'a str, Refusal> {
    claims.get(field).and_then(Value::as_str).ok_or(Refusal(Reason::Malformed))
}

/// Verifies an assertion against the trust document, the required binding and the authoritative time `now`.
/// Checks run in a fixed order and the first failure refuses: shape, key identity and validity, signature, then claims.
pub fn verify(assertion: &Value, trust: &GatewayTrust, now: DateTime<Utc>, expect: &Expect<'_>) -> Result<Verified, Refusal> {
    let key_id = assertion.get("key_id").and_then(Value::as_str).ok_or(Refusal(Reason::Malformed))?;
    let claims = assertion.get("claims").filter(|c| c.is_object()).ok_or(Refusal(Reason::Malformed))?;
    let sig_b64 = assertion.get("signature").and_then(Value::as_str).ok_or(Refusal(Reason::Malformed))?;
    let sig = base64_decode(sig_b64).map_err(|_| Refusal(Reason::Malformed))?;

    let key = trust.key(key_id).ok_or(Refusal(Reason::UnknownKey))?;
    if key.revoked_at.is_some_and(|r| r <= now) {
        return Err(Refusal(Reason::KeyRevoked));
    }
    if now < key.active_from {
        return Err(Refusal(Reason::KeyNotYetActive));
    }
    if key.active_until.is_some_and(|u| now >= u) {
        return Err(Refusal(Reason::KeyExpired));
    }
    if !key.tenants.contains(expect.tenant) {
        return Err(Refusal(Reason::KeyNotForTenant));
    }

    let message = signing_input(claims).map_err(|_| Refusal(Reason::Malformed))?;
    ed25519_verify_strict(&key.public_key, &message, &sig).map_err(|_| Refusal(Reason::BadSignature))?;

    let iss = text(claims, "iss")?;
    let sub = text(claims, "sub")?;
    if iss != key.issuer {
        return Err(Refusal(Reason::UnknownKey));
    }
    if text(claims, "aud")? != AUDIENCE {
        return Err(Refusal(Reason::Audience));
    }
    if text(claims, "tenant")? != expect.tenant {
        return Err(Refusal(Reason::Tenant));
    }
    if text(claims, "tool_name")? != expect.tool {
        return Err(Refusal(Reason::Tool));
    }
    if text(claims, "args_binding_hash")? != expect.args_binding_hash {
        return Err(Refusal(Reason::ArgumentsBinding));
    }
    let iat = parse_utc(text(claims, "iat")?).map_err(|_| Refusal(Reason::TimeFormat))?;
    let exp = parse_utc(text(claims, "exp")?).map_err(|_| Refusal(Reason::TimeFormat))?;
    if (exp - iat).num_seconds() > MAX_TTL_SECONDS || exp <= iat {
        return Err(Refusal(Reason::TtlTooLong));
    }
    if iat > now + chrono::Duration::seconds(MAX_SKEW_SECONDS) {
        return Err(Refusal(Reason::NotYetValid));
    }
    if exp <= now {
        return Err(Refusal(Reason::Expired));
    }
    Ok(Verified { key_id: key_id.to_string(), issuer: iss.to_string(), subject: sub.to_string(), issued_at: iat, expires_at: exp })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    const SEED: [u8; 32] = [7u8; 32];
    const ISSUER: &str = "https://idp.example.test";

    fn key() -> SigningKey {
        SigningKey::from_bytes(&SEED)
    }

    fn trust_doc(until: Value, revoked: Value) -> Value {
        let pk = key().verifying_key().to_bytes();
        json_key(&pk, until, revoked)
    }

    fn json_key(pk: &[u8; 32], until: Value, revoked: Value) -> Value {
        use base64::{engine::general_purpose::STANDARD, Engine};
        serde_json::json!({"schema": TRUST_SCHEMA, "keys": [{
            "key_id": "gw-1", "issuer": ISSUER, "ed25519_public_key_base64": STANDARD.encode(pk),
            "tenants": ["t1"], "active_from_utc": "2026-01-01T00:00:00Z",
            "active_until_utc": until, "revoked_at_utc": revoked}]})
    }

    fn claims(iat: &str, exp: &str) -> Value {
        serde_json::json!({"iss": ISSUER, "sub": "alice", "aud": AUDIENCE, "tenant": "t1",
            "tool_name": "model_promoted", "args_binding_hash": "abc", "iat": iat, "exp": exp})
    }

    fn assertion(claims: &Value) -> Value {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let sig = key().sign(&signing_input(claims).unwrap());
        serde_json::json!({"key_id": "gw-1", "claims": claims, "signature": STANDARD.encode(sig.to_bytes())})
    }

    fn expect() -> Expect<'static> {
        Expect { tenant: "t1", tool: "model_promoted", args_binding_hash: "abc" }
    }

    fn at(s: &str) -> DateTime<Utc> {
        parse_utc(s).unwrap()
    }

    #[test]
    fn a_well_formed_assertion_verifies_and_names_the_subject() {
        let t = GatewayTrust::load(&trust_doc(Value::Null, Value::Null)).unwrap();
        let a = assertion(&claims("2026-12-29T10:00:00Z", "2026-12-29T10:04:00Z"));
        let v = verify(&a, &t, at("2026-12-29T10:01:00Z"), &expect()).unwrap();
        assert_eq!(v.subject, "alice");
        assert_eq!(v.issuer, ISSUER);
    }

    #[test]
    fn every_binding_and_time_refusal_has_its_own_reason() {
        let t = GatewayTrust::load(&trust_doc(Value::Null, Value::Null)).unwrap();
        let now = at("2026-12-29T10:01:00Z");
        let ok = claims("2026-12-29T10:00:00Z", "2026-12-29T10:04:00Z");
        let cases: Vec<(Value, Reason, Expect<'static>)> = vec![
            (assertion(&claims("2026-12-29T10:00:00Z", "2026-12-29T10:04:00Z")), Reason::Tool, Expect { tenant: "t1", tool: "other", args_binding_hash: "abc" }),
            (assertion(&claims("2026-12-29T10:00:00Z", "2026-12-29T10:04:00Z")), Reason::ArgumentsBinding, Expect { tenant: "t1", tool: "model_promoted", args_binding_hash: "zzz" }),
            (assertion(&claims("2026-12-29T10:00:00Z", "2026-12-29T10:04:00Z")), Reason::KeyNotForTenant, Expect { tenant: "t2", tool: "model_promoted", args_binding_hash: "abc" }),
        ];
        for (a, want, e) in cases {
            let got = verify(&a, &t, now, &e).unwrap_err();
            assert_eq!(got, Refusal(want));
        }
        let mut wrong_aud = ok.clone();
        wrong_aud["aud"] = Value::String("someone-else".into());
        assert_eq!(verify(&assertion(&wrong_aud), &t, now, &expect()).unwrap_err(), Refusal(Reason::Audience));
        let mut wrong_tenant = ok.clone();
        wrong_tenant["tenant"] = Value::String("t9".into());
        assert_eq!(verify(&assertion(&wrong_tenant), &t, now, &expect()).unwrap_err(), Refusal(Reason::Tenant));
        assert_eq!(verify(&assertion(&claims("2026-12-29T10:00:00Z", "2026-12-29T10:30:00Z")), &t, now, &expect()).unwrap_err(), Refusal(Reason::TtlTooLong));
        assert_eq!(verify(&assertion(&claims("2026-12-29T10:00:00Z", "2026-12-29T10:04:00Z")), &t, at("2026-12-29T10:04:00Z"), &expect()).unwrap_err(), Refusal(Reason::Expired));
        assert_eq!(verify(&assertion(&claims("2026-12-29T10:10:00Z", "2026-12-29T10:14:00Z")), &t, now, &expect()).unwrap_err(), Refusal(Reason::NotYetValid));
        assert_eq!(verify(&assertion(&claims("2026-12-29T10:00:60Z", "2026-12-29T10:04:00Z")), &t, now, &expect()).unwrap_err(), Refusal(Reason::TimeFormat));
    }

    #[test]
    fn a_tampered_claim_fails_the_signature_and_a_wrong_key_is_unknown() {
        let t = GatewayTrust::load(&trust_doc(Value::Null, Value::Null)).unwrap();
        let now = at("2026-12-29T10:01:00Z");
        let mut a = assertion(&claims("2026-12-29T10:00:00Z", "2026-12-29T10:04:00Z"));
        a["claims"]["sub"] = Value::String("mallory".into());
        assert_eq!(verify(&a, &t, now, &expect()).unwrap_err(), Refusal(Reason::BadSignature));
        let mut b = assertion(&claims("2026-12-29T10:00:00Z", "2026-12-29T10:04:00Z"));
        b["key_id"] = Value::String("gw-2".into());
        assert_eq!(verify(&b, &t, now, &expect()).unwrap_err(), Refusal(Reason::UnknownKey));
    }

    #[test]
    fn key_validity_and_revocation_are_judged_at_the_given_time() {
        let now = at("2026-12-29T10:01:00Z");
        let a = assertion(&claims("2026-12-29T10:00:00Z", "2026-12-29T10:04:00Z"));
        let revoked = GatewayTrust::load(&trust_doc(Value::Null, Value::String("2026-12-29T10:00:30Z".into()))).unwrap();
        assert_eq!(verify(&a, &revoked, now, &expect()).unwrap_err(), Refusal(Reason::KeyRevoked));
        // Before the revocation, the same assertion still verifies: history is judged at its own time.
        assert!(verify(&a, &revoked, at("2026-12-29T10:00:10Z"), &expect()).is_ok());
        let expired = GatewayTrust::load(&trust_doc(Value::String("2026-12-29T10:00:45Z".into()), Value::Null)).unwrap();
        assert_eq!(verify(&a, &expired, now, &expect()).unwrap_err(), Refusal(Reason::KeyExpired));
    }

    #[test]
    fn a_malformed_trust_document_is_refused_whole() {
        let mut dup = trust_doc(Value::Null, Value::Null);
        let k = dup["keys"][0].clone();
        dup["keys"].as_array_mut().unwrap().push(k);
        assert!(GatewayTrust::load(&dup).is_err());
        let mut no_tenant = trust_doc(Value::Null, Value::Null);
        no_tenant["keys"][0]["tenants"] = Value::Array(vec![]);
        assert!(GatewayTrust::load(&no_tenant).is_err());
        let mut bad_schema = trust_doc(Value::Null, Value::Null);
        bad_schema["schema"] = Value::String("aigov.crypto_trust.v3".into());
        assert!(GatewayTrust::load(&bad_schema).is_err());
    }
}

#[cfg(test)]
mod vector_tests {
    use super::*;

    const VECTORS: &str = include_str!("../../contracts/identity-assertion/vectors.json");
    const CANONICAL: &str = include_str!("../../contracts/identity-assertion/canonical_vectors.json");

    fn observe(case: &Value) -> Value {
        let Ok(trust) = GatewayTrust::load(&case["trust"]) else {
            return serde_json::json!({"result": "trust_refused"});
        };
        let now = parse_utc(case["now_utc"].as_str().unwrap()).unwrap();
        let e = &case["expect"];
        let tenant = e["tenant"].as_str().unwrap();
        let tool = e["tool"].as_str().unwrap();
        let args = e["args_binding_hash"].as_str().unwrap();
        match verify(&case["assertion"], &trust, now, &Expect { tenant, tool, args_binding_hash: args }) {
            Ok(v) => serde_json::json!({"result": "verified", "subject": v.subject}),
            Err(Refusal(r)) => serde_json::json!({"result": "refused", "reason": r.as_str()}),
        }
    }

    #[test]
    fn every_shared_verification_vector_matches_the_expectation() {
        let doc: Value = serde_json::from_str(VECTORS).unwrap();
        assert_eq!(doc["audience"], AUDIENCE);
        assert_eq!(doc["domain"].as_str().unwrap().as_bytes(), DOMAIN);
        let cases = doc["cases"].as_array().unwrap();
        assert!(cases.len() >= 29);
        for case in cases {
            let name = case["name"].as_str().unwrap();
            assert_eq!(observe(case), case["expected"], "vector {name}");
        }
    }

    #[test]
    fn every_shared_canonical_vector_matches() {
        let doc: Value = serde_json::from_str(CANONICAL).unwrap();
        for case in doc["cases"].as_array().unwrap() {
            let got = String::from_utf8(crate::canonical_json::canonical_json_bytes(&case["input"])).unwrap();
            assert_eq!(got, case["canonical"].as_str().unwrap());
        }
    }
}
