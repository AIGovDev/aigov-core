//! The authenticated trust manifest: verification and the monotonic version rule (ADR: docs/architecture/adr-trust-manifest.md).
//!
//! A manifest is a hybrid envelope under purpose `trust_manifest`, signed by the operator's trust root. Its payload carries the
//! authorization trust document the manifest installs, a monotonic `version`, and the digest of the manifest it succeeds. The
//! functions here are pure: the root, the clock, and the anchor (the last accepted version and digest, held by the caller in the
//! deployment database) are inputs. Nothing here reads a file, a database or the environment, and every refusal is a stable code.
//!
//! What this module does not establish: that the anchor itself is current. Coordinated rollback of the anchor and the manifest file
//! together is not detected here, and the ADR records that limit.

use crate::crypto_trust::{load_trust, payload_digest, verify_envelope, Reason, TrustStore};
use crate::identity_assertion::GatewayTrust;
use chrono::{DateTime, Utc};
use serde_json::Value;

pub const SCHEMA: &str = "aigov.trust_manifest.v1";
pub const PURPOSE: &str = "trust_manifest";
const PROFILE: &str = "hybrid-v1";
/// Clock skew allowed between the verifier and a manifest's issue time, in seconds.
pub const MAX_SKEW_SECONDS: i64 = 30;

/// A refusal. `code()` is the stable code an operator and a test see.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    Malformed(&'static str),
    SignatureInvalid(&'static str),
    NotYetValid,
    Expired,
    Rollback,
    Conflict,
    Gap,
    PreviousDigestMismatch,
    BootstrapMismatch,
}

impl Refusal {
    pub fn code(&self) -> &'static str {
        match self {
            Refusal::Malformed(_) => "MANIFEST_MALFORMED",
            Refusal::SignatureInvalid(_) => "MANIFEST_SIGNATURE_INVALID",
            Refusal::NotYetValid => "MANIFEST_NOT_YET_VALID",
            Refusal::Expired => "MANIFEST_EXPIRED",
            Refusal::Rollback => "MANIFEST_VERSION_ROLLBACK",
            Refusal::Conflict => "MANIFEST_VERSION_CONFLICT",
            Refusal::Gap => "MANIFEST_VERSION_GAP",
            Refusal::PreviousDigestMismatch => "MANIFEST_PREVIOUS_DIGEST_MISMATCH",
            Refusal::BootstrapMismatch => "MANIFEST_BOOTSTRAP_MISMATCH",
        }
    }
}

/// A manifest that verified under the root, with the fields the version rule needs.
#[derive(Debug)]
pub struct Accepted {
    pub version: u64,
    pub digest: String,
    pub previous_digest: Option<String>,
    pub expires_at: DateTime<Utc>,
    /// The authorization trust document this manifest installs, parsed.
    pub trust: TrustStore,
    /// The identity-gateway trust document this manifest installs, parsed. One manifest installs both, under one version.
    pub identity: GatewayTrust,
}

/// The last accepted version and its digest: the freshness anchor's content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Anchor {
    pub version: u64,
    pub digest: String,
}

/// The outcome of applying an accepted manifest to the anchor.
#[derive(Debug, PartialEq, Eq)]
pub enum Transition {
    /// The first manifest, matching the operator's configured bootstrap exactly.
    Bootstrapped,
    /// The same version and digest as the anchor: nothing changes.
    Unchanged,
    /// The next version, succeeding the anchored digest.
    Advanced { from: u64 },
}

fn time_field(obj: &serde_json::Map<String, Value>, name: &'static str) -> Result<DateTime<Utc>, Refusal> {
    let text = obj.get(name).and_then(Value::as_str).ok_or(Refusal::Malformed(name))?;
    DateTime::parse_from_rfc3339(text)
        .map(|t| t.with_timezone(&Utc))
        .map_err(|_| Refusal::Malformed(name))
}

fn is_digest(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Verify one manifest under the root. Checks, in order: schema, version and previous digest shape, time window, signature under the
/// root for purpose `trust_manifest`, and that the installed trust document parses. Returns the accepted fields, or the first refusal.
pub fn verify(envelope: &Value, payload: &Value, root: &TrustStore, now: DateTime<Utc>) -> Result<Accepted, Refusal> {
    let obj = payload.as_object().ok_or(Refusal::Malformed("payload"))?;
    if obj.get("schema").and_then(Value::as_str) != Some(SCHEMA) {
        return Err(Refusal::Malformed("schema"));
    }
    let version = obj
        .get("version")
        .and_then(Value::as_u64)
        .filter(|v| *v >= 1)
        .ok_or(Refusal::Malformed("version"))?;
    let previous_digest = match obj.get("previous_digest") {
        Some(Value::Null) => None,
        Some(Value::String(text)) if is_digest(text) => Some(text.clone()),
        _ => return Err(Refusal::Malformed("previous_digest")),
    };
    if (version == 1) != previous_digest.is_none() {
        return Err(Refusal::Malformed("previous_digest is null exactly for version 1"));
    }
    let issued = time_field(obj, "issued_at_utc")?;
    let expires = time_field(obj, "expires_at_utc")?;
    if expires <= issued {
        return Err(Refusal::Malformed("expires_at_utc must be after issued_at_utc"));
    }
    if (issued - now).num_seconds() > MAX_SKEW_SECONDS {
        return Err(Refusal::NotYetValid);
    }
    if expires <= now {
        return Err(Refusal::Expired);
    }
    if envelope.get("purpose").and_then(Value::as_str) != Some(PURPOSE) {
        return Err(Refusal::SignatureInvalid("envelope purpose is not trust_manifest"));
    }
    match verify_envelope(envelope, payload, root, now, &[PROFILE], None) {
        Reason::Ok => {}
        other => return Err(Refusal::SignatureInvalid(other.as_str())),
    }
    let trust_document = obj.get("trust").ok_or(Refusal::Malformed("trust"))?;
    let trust = load_trust(trust_document).map_err(|_| Refusal::Malformed("installed trust document"))?;
    let identity_document = obj.get("identity_gateway").ok_or(Refusal::Malformed("identity_gateway"))?;
    let identity = GatewayTrust::load(identity_document).map_err(|_| Refusal::Malformed("installed identity gateway trust"))?;
    let digest = payload_digest(payload).map_err(|_| Refusal::Malformed("payload digest"))?;
    Ok(Accepted { version, digest, previous_digest, expires_at: expires, trust, identity })
}

/// Apply an accepted manifest to the anchor. With no anchor, the manifest must be the operator's configured bootstrap exactly. With an
/// anchor: the same version must carry the same digest; the next version must succeed the anchored digest; anything lower is a rollback;
/// anything higher than the next version is a gap, which the operator closes by installing the intermediate versions.
pub fn transition(anchor: Option<&Anchor>, bootstrap: &Anchor, accepted: &Accepted) -> Result<Transition, Refusal> {
    match anchor {
        None => {
            if accepted.version == bootstrap.version && accepted.digest == bootstrap.digest {
                Ok(Transition::Bootstrapped)
            } else {
                Err(Refusal::BootstrapMismatch)
            }
        }
        Some(a) => {
            if accepted.version == a.version {
                if accepted.digest == a.digest {
                    Ok(Transition::Unchanged)
                } else {
                    Err(Refusal::Conflict)
                }
            } else if accepted.version < a.version {
                Err(Refusal::Rollback)
            } else if accepted.version > a.version + 1 {
                Err(Refusal::Gap)
            } else if accepted.previous_digest.as_deref() == Some(a.digest.as_str()) {
                Ok(Transition::Advanced { from: a.version })
            } else {
                Err(Refusal::PreviousDigestMismatch)
            }
        }
    }
}

/// The anchor a manifest would leave behind, after it is accepted.
pub fn anchor_of(accepted: &Accepted) -> Anchor {
    Anchor { version: accepted.version, digest: accepted.digest.clone() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto_trust::{public_keys_for_seeds, sign_envelope, SignRequest};
    use chrono::{Duration, TimeZone};
    use serde_json::json;

    const ROOT_ED: [u8; 32] = [0x51; 32];
    const ROOT_ML: [u8; 32] = [0x52; 32];
    const OTHER_ED: [u8; 32] = [0x61; 32];
    const OTHER_ML: [u8; 32] = [0x62; 32];

    fn iso(t: DateTime<Utc>) -> String {
        t.format("%Y-%m-%dT%H:%M:%SZ").to_string()
    }

    fn root_document(ed: &[u8; 32], ml: &[u8; 32]) -> Value {
        let (ed_pub, ml_pub) = public_keys_for_seeds(ed, ml).unwrap();
        use base64::{engine::general_purpose::STANDARD, Engine};
        json!({"schema": "aigov.crypto_trust.v3", "issuers": [{"issuer_id": "trust-root", "keys": [{
            "profile": "hybrid-v1",
            "ed25519_public_key_base64": STANDARD.encode(ed_pub),
            "ml_dsa_65_public_key_base64": STANDARD.encode(ml_pub),
            "purposes": ["trust_manifest"], "tenants": ["trust"],
            "active_from_utc": "2020-01-01T00:00:00Z", "active_until_utc": null, "revoked_at_utc": null}]}]})
    }

    fn root(ed: &[u8; 32], ml: &[u8; 32]) -> TrustStore {
        load_trust(&root_document(ed, ml)).unwrap()
    }

    /// The identity-gateway trust document this manifest installs: one gateway key for the test tenant.
    fn installed_identity() -> Value {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let pk = [0x81u8; 32];
        let ed_pub = ed25519_dalek::SigningKey::from_bytes(&pk).verifying_key().to_bytes();
        json!({"schema": "aigov.identity_gateway_trust.v1", "keys": [{
            "key_id": "gw-1", "issuer": "identity-gateway", "ed25519_public_key_base64": STANDARD.encode(ed_pub),
            "tenants": ["tenant-a"], "active_from_utc": "2020-01-01T00:00:00Z", "active_until_utc": null, "revoked_at_utc": null}]})
    }

    fn installed_trust() -> Value {
        // The authorization trust document this manifest installs: one execution key, valid for the test tenant.
        let (ed, ml) = ([0x71u8; 32], [0x72u8; 32]);
        let (ed_pub, ml_pub) = public_keys_for_seeds(&ed, &ml).unwrap();
        use base64::{engine::general_purpose::STANDARD, Engine};
        json!({"schema": "aigov.crypto_trust.v3", "issuers": [{"issuer_id": "core-authorization/execution_authorization", "keys": [{
            "profile": "hybrid-v1",
            "ed25519_public_key_base64": STANDARD.encode(ed_pub),
            "ml_dsa_65_public_key_base64": STANDARD.encode(ml_pub),
            "purposes": ["execution_authorization"], "tenants": ["tenant-a"],
            "active_from_utc": "2020-01-01T00:00:00Z", "active_until_utc": null, "revoked_at_utc": null}]}]})
    }

    struct Built {
        envelope: Value,
        payload: Value,
    }

    fn build(
        version: u64,
        previous: Option<&str>,
        issued: DateTime<Utc>,
        expires: DateTime<Utc>,
        ed: &[u8; 32],
        ml: &[u8; 32],
    ) -> Built {
        let payload = json!({
            "schema": SCHEMA,
            "version": version,
            "previous_digest": previous,
            "issued_at_utc": iso(issued),
            "expires_at_utc": iso(expires),
            "trust": installed_trust(),
            "identity_gateway": installed_identity(),
        });
        let envelope = sign_envelope(&SignRequest {
            purpose: PURPOSE,
            issuer_id: "trust-root",
            signer: "trust-root-operator",
            created_at_utc: &iso(issued),
            expires_at_utc: Some(&iso(expires)),
            payload: &payload,
            ed25519_seed: ed,
            ml_dsa_65_seed: ml,
            trust: &root(ed, ml),
            now: issued,
            profile: PROFILE,
            policy_bundle_digest: None,
        })
        .expect("sign the manifest");
        Built { envelope, payload }
    }

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 6, 1, 12, 0, 0).unwrap()
    }

    fn good(version: u64, previous: Option<&str>) -> Built {
        let t = now();
        build(version, previous, t - Duration::minutes(5), t + Duration::days(30), &ROOT_ED, &ROOT_ML)
    }

    fn accept(b: &Built) -> Result<Accepted, Refusal> {
        verify(&b.envelope, &b.payload, &root(&ROOT_ED, &ROOT_ML), now())
    }

    fn bootstrap_of(a: &Accepted) -> Anchor {
        anchor_of(a)
    }

    #[test]
    fn a_manifest_signed_by_the_root_verifies_and_its_digest_is_the_payload_digest() {
        let b = good(1, None);
        let a = accept(&b).expect("accepted");
        assert_eq!(a.version, 1);
        assert_eq!(a.digest, payload_digest(&b.payload).unwrap());
        assert!(a.previous_digest.is_none());
    }

    #[test]
    fn a_tampered_payload_is_refused_as_a_signature_failure() {
        // The expiry moves, and the shape stays valid, so the refusal comes from the signature, not from the shape check.
        let mut b = good(1, None);
        b.payload["expires_at_utc"] = json!(iso(now() + Duration::days(90)));
        assert_eq!(accept(&b).unwrap_err().code(), "MANIFEST_SIGNATURE_INVALID");
    }

    #[test]
    fn a_manifest_signed_by_another_key_is_refused() {
        let t = now();
        let b = build(1, None, t - Duration::minutes(5), t + Duration::days(30), &OTHER_ED, &OTHER_ML);
        // The envelope is signed by OTHER, the root trusts ROOT: the key lookup fails.
        assert_eq!(accept(&b).unwrap_err().code(), "MANIFEST_SIGNATURE_INVALID");
    }

    #[test]
    fn an_envelope_for_another_purpose_is_refused() {
        let mut b = good(1, None);
        b.envelope["purpose"] = json!("execution_authorization");
        assert_eq!(accept(&b).unwrap_err().code(), "MANIFEST_SIGNATURE_INVALID");
    }

    #[test]
    fn a_wrong_schema_is_malformed() {
        let mut b = good(1, None);
        b.payload["schema"] = json!("aigov.trust_manifest.v0");
        assert_eq!(accept(&b).unwrap_err().code(), "MANIFEST_MALFORMED");
    }

    #[test]
    fn version_zero_is_malformed() {
        let t = now();
        let b = build(0, None, t - Duration::minutes(5), t + Duration::days(30), &ROOT_ED, &ROOT_ML);
        assert_eq!(accept(&b).unwrap_err().code(), "MANIFEST_MALFORMED");
    }

    #[test]
    fn the_first_version_must_have_no_previous_digest_and_later_versions_must_have_one() {
        let t = now();
        let v1_with_previous = build(1, Some(&"a".repeat(64)), t - Duration::minutes(5), t + Duration::days(30), &ROOT_ED, &ROOT_ML);
        assert_eq!(accept(&v1_with_previous).unwrap_err().code(), "MANIFEST_MALFORMED");
        let v2_without = build(2, None, t - Duration::minutes(5), t + Duration::days(30), &ROOT_ED, &ROOT_ML);
        assert_eq!(accept(&v2_without).unwrap_err().code(), "MANIFEST_MALFORMED");
    }

    #[test]
    fn an_uppercase_or_short_previous_digest_is_malformed() {
        let t = now();
        let upper = build(2, Some(&"A".repeat(64)), t - Duration::minutes(5), t + Duration::days(30), &ROOT_ED, &ROOT_ML);
        assert_eq!(accept(&upper).unwrap_err().code(), "MANIFEST_MALFORMED");
        let short = build(2, Some("abcd"), t - Duration::minutes(5), t + Duration::days(30), &ROOT_ED, &ROOT_ML);
        assert_eq!(accept(&short).unwrap_err().code(), "MANIFEST_MALFORMED");
    }

    #[test]
    fn an_expired_manifest_is_refused() {
        let t = now();
        let b = build(1, None, t - Duration::days(2), t - Duration::minutes(1), &ROOT_ED, &ROOT_ML);
        assert_eq!(accept(&b).unwrap_err().code(), "MANIFEST_EXPIRED");
    }

    #[test]
    fn a_manifest_issued_in_the_future_beyond_the_skew_is_not_yet_valid() {
        let t = now();
        let b = build(1, None, t + Duration::hours(1), t + Duration::days(30), &ROOT_ED, &ROOT_ML);
        assert_eq!(accept(&b).unwrap_err().code(), "MANIFEST_NOT_YET_VALID");
    }

    #[test]
    fn an_installed_trust_document_that_does_not_parse_is_malformed() {
        let t = now();
        let mut payload = json!({
            "schema": SCHEMA, "version": 1, "previous_digest": null,
            "issued_at_utc": iso(t - Duration::minutes(5)), "expires_at_utc": iso(t + Duration::days(30)),
            "trust": {"schema": "aigov.crypto_trust.v3", "issuers": "not a list"},
        });
        let envelope = sign_envelope(&SignRequest {
            purpose: PURPOSE, issuer_id: "trust-root", signer: "trust-root-operator",
            created_at_utc: &iso(t - Duration::minutes(5)), expires_at_utc: Some(&iso(t + Duration::days(30))),
            payload: &payload, ed25519_seed: &ROOT_ED, ml_dsa_65_seed: &ROOT_ML,
            trust: &root(&ROOT_ED, &ROOT_ML), now: t, profile: PROFILE, policy_bundle_digest: None,
        })
        .unwrap();
        payload["trust"]["issuers"] = json!("still not a list");
        let b = Built { envelope, payload: payload.clone() };
        assert!(accept(&Built { envelope: b.envelope.clone(), payload: b.payload }).is_err());
    }

    #[test]
    fn the_bootstrap_accepts_only_the_configured_first_version_and_digest() {
        let a = accept(&good(1, None)).unwrap();
        let expected = bootstrap_of(&a);
        assert_eq!(transition(None, &expected, &a).unwrap(), Transition::Bootstrapped);
        let wrong = Anchor { version: 1, digest: "f".repeat(64) };
        assert_eq!(transition(None, &wrong, &a).unwrap_err().code(), "MANIFEST_BOOTSTRAP_MISMATCH");
        let later = Anchor { version: 2, digest: a.digest.clone() };
        assert_eq!(transition(None, &later, &a).unwrap_err().code(), "MANIFEST_BOOTSTRAP_MISMATCH");
    }

    #[test]
    fn the_same_version_and_digest_is_unchanged_and_the_same_version_with_another_digest_conflicts() {
        let a1 = accept(&good(1, None)).unwrap();
        let anchor = bootstrap_of(&a1);
        assert_eq!(transition(Some(&anchor), &anchor, &a1).unwrap(), Transition::Unchanged);
        let other = Accepted { digest: "e".repeat(64), ..a1 };
        assert_eq!(transition(Some(&anchor), &anchor, &other).unwrap_err().code(), "MANIFEST_VERSION_CONFLICT");
    }

    #[test]
    fn the_next_version_advances_only_when_it_succeeds_the_anchored_digest() {
        let a1 = accept(&good(1, None)).unwrap();
        let anchor = bootstrap_of(&a1);
        let b2 = good(2, Some(&anchor.digest));
        let a2 = accept(&b2).unwrap();
        assert_eq!(transition(Some(&anchor), &anchor, &a2).unwrap(), Transition::Advanced { from: 1 });

        let stale = good(2, Some(&"d".repeat(64)));
        let a2_stale = accept(&stale).unwrap();
        assert_eq!(
            transition(Some(&anchor), &anchor, &a2_stale).unwrap_err().code(),
            "MANIFEST_PREVIOUS_DIGEST_MISMATCH"
        );
    }

    #[test]
    fn an_older_version_is_a_rollback_and_a_later_jump_is_a_gap() {
        let a1 = accept(&good(1, None)).unwrap();
        let a2 = accept(&good(2, Some(&a1.digest))).unwrap();
        let anchor2 = anchor_of(&a2);
        assert_eq!(transition(Some(&anchor2), &anchor2, &a1).unwrap_err().code(), "MANIFEST_VERSION_ROLLBACK");
        let a4 = accept(&good(4, Some(&"c".repeat(64)))).unwrap();
        assert_eq!(transition(Some(&anchor2), &anchor2, &a4).unwrap_err().code(), "MANIFEST_VERSION_GAP");
    }

    #[test]
    fn a_rolled_back_revocation_cannot_be_restored_by_an_older_manifest() {
        // The anchor is version 3 (a later revocation). An older manifest that predates the revocation is refused, whatever it says.
        let a1 = accept(&good(1, None)).unwrap();
        let a2 = accept(&good(2, Some(&a1.digest))).unwrap();
        let a3 = accept(&good(3, Some(&a2.digest))).unwrap();
        let anchor3 = anchor_of(&a3);
        assert_eq!(transition(Some(&anchor3), &anchor3, &a2).unwrap_err().code(), "MANIFEST_VERSION_ROLLBACK");
        assert_eq!(transition(Some(&anchor3), &anchor3, &a1).unwrap_err().code(), "MANIFEST_VERSION_ROLLBACK");
    }

    #[test]
    fn a_successful_chain_of_transitions_leaves_the_last_version_anchored() {
        let mut anchor: Option<Anchor> = None;
        let bootstrap = anchor_of(&accept(&good(1, None)).unwrap());
        let mut previous: Option<String> = None;
        for v in 1..=3u64 {
            let b = good(v, previous.as_deref());
            let a = accept(&b).unwrap();
            transition(anchor.as_ref(), &bootstrap, &a).unwrap();
            previous = Some(a.digest.clone());
            anchor = Some(anchor_of(&a));
        }
        assert_eq!(anchor.unwrap().version, 3);
    }

    #[test]
    fn every_refusal_code_is_stable_and_distinct() {
        let codes = [
            Refusal::Malformed("x"), Refusal::SignatureInvalid("x"), Refusal::NotYetValid, Refusal::Expired,
            Refusal::Rollback, Refusal::Conflict, Refusal::Gap, Refusal::PreviousDigestMismatch, Refusal::BootstrapMismatch,
        ]
        .map(|r| r.code());
        let unique: std::collections::HashSet<_> = codes.iter().collect();
        assert_eq!(unique.len(), codes.len());
        assert!(codes.iter().all(|c| c.starts_with("MANIFEST_")));
    }
}
