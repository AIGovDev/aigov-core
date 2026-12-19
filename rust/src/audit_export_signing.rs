//! Ed25519 signing and verification for ``aigov.audit_export.v1`` documents.

use crate::bundle::portable_evidence_digest_v1;
use crate::canonical_json::{canonical_json_bytes, sha256_hex_bytes, sort_json_value};
use crate::policy_signing::{
    apply_timestamp, canonical_utc_timestamp, enforce_key_window, expired_at, is_key_revoked,
    is_kid, kid_for_verifying_key, parse_rfc3339_utc, require_canonical_timestamp,
    PolicyTrustStore, RecordFacts, RecordReport, ALG_ED25519, ALLOWED_SIGNATURE_ALGS,
};
use crate::replay_validation::{export_run_id, EXPORT_SCHEMA_V1};
use crate::schema::EvidenceEvent;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const SIGNATURE_KIND_ED25519: &str = "ed25519";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditExportSigningPayload {
    pub schema_version: String,
    pub run_id: String,
    pub policy_version: String,
    pub environment: String,
    pub bundle_sha256: String,
    pub events_content_sha256: String,
    pub chain_head_record_sha256: String,
    pub decision_verdict: String,
}

pub fn canonical_audit_export_signing_payload(export: &Value) -> AuditExportSigningPayload {
    let mut doc = export.clone();
    if let Some(obj) = doc.as_object_mut() {
        obj.remove("signatures");
    }
    let eh = doc
        .get("evidence_hashes")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    let decision = doc
        .get("decision")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    let chain_head = eh
        .get("chain_head_record_sha256")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    AuditExportSigningPayload {
        schema_version: doc
            .get("schema_version")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string(),
        run_id: export_run_id(&doc).unwrap_or_default(),
        policy_version: doc
            .get("policy_version")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string(),
        environment: doc
            .get("environment")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string(),
        bundle_sha256: eh
            .get("bundle_sha256")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase(),
        events_content_sha256: eh
            .get("events_content_sha256")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase(),
        chain_head_record_sha256: chain_head.trim().to_ascii_lowercase(),
        decision_verdict: decision
            .get("verdict")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string(),
    }
}

/// Payload version of signature records that bind their own metadata. Records without
/// `payload_version` are legacy (v1): they cover only the content payload.
pub const PAYLOAD_VERSION_V2: u64 = 2;

/// v2 digest: binds issuer, signer, creation time, expiry and the content payload.
/// Trims the metadata the same way the signer and verifier both do.
pub fn audit_export_signing_digest_v2(
    export: &Value,
    issuer_id: &str,
    signer: &str,
    created_at_utc: &str,
    expires_at_utc: Option<&str>,
) -> Result<String, String> {
    let payload = canonical_audit_export_signing_payload(export);
    let mut obj = serde_json::to_value(&payload).expect("payload json");
    let document_sha256 = document_digest_sha256(export)?;
    if let Some(map) = obj.as_object_mut() {
        map.insert("payload_version".to_string(), json!(PAYLOAD_VERSION_V2));
        map.insert("issuer_id".to_string(), json!(issuer_id.trim()));
        map.insert("signer".to_string(), json!(signer.trim()));
        map.insert("created_at_utc".to_string(), json!(created_at_utc.trim()));
        map.insert(
            "expires_at_utc".to_string(),
            match expires_at_utc {
                Some(e) => json!(e.trim()),
                None => Value::Null,
            },
        );
        map.insert("document_sha256".to_string(), json!(document_sha256));
    }
    Ok(sha256_hex_bytes(&canonical_json_bytes(&obj)))
}

/// Payload version of records that also bind `alg` and `kid` (the key identifier).
pub const PAYLOAD_VERSION_V3: u64 = 3;

/// v3 digest: the v2 binding plus `alg` and `kid`. Mirrors python `audit_export_signing_digest_v3`.
pub fn audit_export_signing_digest_v3(
    export: &Value,
    issuer_id: &str,
    signer: &str,
    created_at_utc: &str,
    expires_at_utc: Option<&str>,
    alg: &str,
    kid: &str,
) -> Result<String, String> {
    let payload = canonical_audit_export_signing_payload(export);
    let mut obj = serde_json::to_value(&payload).expect("payload json");
    let document_sha256 = document_digest_sha256(export)?;
    if let Some(map) = obj.as_object_mut() {
        map.insert("payload_version".to_string(), json!(PAYLOAD_VERSION_V3));
        map.insert("alg".to_string(), json!(alg));
        map.insert("kid".to_string(), json!(kid));
        map.insert("issuer_id".to_string(), json!(issuer_id.trim()));
        map.insert("signer".to_string(), json!(signer.trim()));
        map.insert("created_at_utc".to_string(), json!(created_at_utc.trim()));
        map.insert(
            "expires_at_utc".to_string(),
            match expires_at_utc {
                Some(e) => json!(e.trim()),
                None => Value::Null,
            },
        );
        map.insert("document_sha256".to_string(), json!(document_sha256));
    }
    Ok(sha256_hex_bytes(&canonical_json_bytes(&obj)))
}

/// SHA-256 of the canonical JSON of the whole export, excluding its `signatures` array.
/// Binds every unsigned-before field (log_chain, run metadata, decision details, ...).
/// Only integers in `[-2^63, 2^64-1]` are accepted (i64 or u64). Floating-point numbers and
/// larger integers are refused: serde_json stores them as f64 (no arbitrary precision), so
/// their canonical form would not match Python's. Python enforces the same range.
pub fn document_digest_sha256(export: &Value) -> Result<String, String> {
    fn reject_unsupported_numbers(v: &Value) -> Result<(), String> {
        match v {
            Value::Number(n) if !n.is_i64() && !n.is_u64() => Err(
                "signed exports must not contain floating-point numbers or integers outside \
                 [-9223372036854775808, 18446744073709551615]"
                    .to_string(),
            ),
            Value::Array(a) => a.iter().try_for_each(reject_unsupported_numbers),
            Value::Object(o) => o.values().try_for_each(reject_unsupported_numbers),
            _ => Ok(()),
        }
    }
    let mut doc = export.clone();
    if let Some(obj) = doc.as_object_mut() {
        obj.remove("signatures");
    }
    reject_unsupported_numbers(&doc)?;
    Ok(sha256_hex_bytes(&canonical_json_bytes(&doc)))
}

pub fn audit_export_payload_digest_sha256_hex(export: &Value) -> String {
    let payload = canonical_audit_export_signing_payload(export);
    sha256_hex_bytes(&canonical_json_bytes(&payload))
}

fn require_sha256_hex(label: &str, value: &str) -> Result<String, String> {
    let v = value.trim().to_ascii_lowercase();
    if v.len() != 64 || !v.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("{label} must be 64 lowercase hex characters"));
    }
    Ok(v)
}

pub fn validate_export_schema_version(export: &Value) -> Result<(), String> {
    let schema = export
        .get("schema_version")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if schema != EXPORT_SCHEMA_V1 {
        return Err(format!(
            "unsupported export schema {schema:?} (expected {EXPORT_SCHEMA_V1})"
        ));
    }
    Ok(())
}

pub fn validate_export_run_id_consistency(export: &Value) -> Result<String, String> {
    let run_id =
        export_run_id(export).ok_or_else(|| "run.run_id is missing or empty".to_string())?;
    let events = export
        .get("evidence_events")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "evidence_events must be an array".to_string())?;
    for (i, ev) in events.iter().enumerate() {
        let ev_run = ev
            .get("run_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        if ev_run != run_id {
            return Err(format!(
                "evidence_events[{i}].run_id {ev_run:?} inconsistent with run.run_id {run_id:?}"
            ));
        }
    }
    Ok(run_id)
}

pub fn validate_events_content_sha256(export: &Value, run_id: &str) -> Result<(), String> {
    let eh = export
        .get("evidence_hashes")
        .and_then(|v| v.as_object())
        .ok_or_else(|| "evidence_hashes must be an object".to_string())?;
    let declared = require_sha256_hex(
        "evidence_hashes.events_content_sha256",
        eh.get("events_content_sha256")
            .and_then(|v| v.as_str())
            .unwrap_or(""),
    )?;
    let events = export
        .get("evidence_events")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "evidence_events must be an array".to_string())?;
    let mut parsed: Vec<EvidenceEvent> = Vec::with_capacity(events.len());
    for (i, item) in events.iter().enumerate() {
        let ev: EvidenceEvent = serde_json::from_value(item.clone())
            .map_err(|e| format!("evidence_events[{i}] invalid: {e}"))?;
        parsed.push(ev);
    }
    let recomputed = portable_evidence_digest_v1(run_id, &parsed);
    if recomputed != declared {
        return Err(
            "events_content_sha256 mismatch: export evidence does not match recomputed digest"
                .to_string(),
        );
    }
    Ok(())
}

pub fn validate_bundle_sha256_field(export: &Value) -> Result<String, String> {
    let eh = export
        .get("evidence_hashes")
        .and_then(|v| v.as_object())
        .ok_or_else(|| "evidence_hashes must be an object".to_string())?;
    require_sha256_hex(
        "evidence_hashes.bundle_sha256",
        eh.get("bundle_sha256")
            .and_then(|v| v.as_str())
            .unwrap_or(""),
    )
}

pub fn validate_signed_audit_export_integrity(
    export: &Value,
) -> Result<AuditExportSigningPayload, String> {
    validate_export_schema_version(export)?;
    let run_id = validate_export_run_id_consistency(export)?;
    validate_events_content_sha256(export, &run_id)?;
    validate_bundle_sha256_field(export)?;
    let payload = canonical_audit_export_signing_payload(export);
    if payload.run_id != run_id {
        return Err("canonical signing payload run_id mismatch".to_string());
    }
    Ok(payload)
}

/// Cryptographic and digest check of one export record. Does not decide expiry or revocation.
/// Returns the verified issuer id and the facts of the record (times are claims).
fn check_export_record(
    export: &Value,
    record: &Value,
    trust: &PolicyTrustStore,
    expected_issuer_id: Option<&str>,
) -> Result<(String, RecordFacts), String> {
    let sig_obj = record
        .as_object()
        .ok_or_else(|| "signature record must be an object".to_string())?;
    if sig_obj.get("kind").and_then(|v| v.as_str()) != Some(SIGNATURE_KIND_ED25519) {
        return Err("unsupported signature kind".to_string());
    }
    let issuer_id = sig_obj
        .get("issuer_id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if issuer_id.is_empty() {
        return Err("signature issuer_id missing".to_string());
    }
    if let Some(expected) = expected_issuer_id {
        if expected.trim() != issuer_id {
            return Err(format!(
                "signature issuer_id {issuer_id} does not match expected {expected}"
            ));
        }
    }
    let expires: Option<String> = match sig_obj.get("expires_at_utc") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Some(_) => {
            return Err("signature expires_at_utc must be a non-empty string or null".to_string())
        }
    };
    if let Some(e) = expires.as_deref() {
        parse_rfc3339_utc(e)?;
    }
    let sig = sig_obj
        .get("signature")
        .and_then(|v| v.as_object())
        .ok_or_else(|| "signature object missing".to_string())?;
    if sig.get("encoding").and_then(|v| v.as_str()) != Some("base64") {
        return Err("unsupported signature encoding".to_string());
    }
    let sig_b64 = sig
        .get("value")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if sig_b64.is_empty() {
        return Err("signature value empty".to_string());
    }
    let sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(sig_b64)
        .map_err(|e| format!("invalid signature base64: {e}"))?;
    let signature = Signature::from_slice(sig_bytes.as_slice())
        .map_err(|e| format!("invalid ed25519 signature bytes: {e}"))?;
    let recorded = sig_obj
        .get("payload_digest_sha256")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let keys = trust
        .ed25519_pubkeys
        .get(&issuer_id)
        .ok_or_else(|| format!("no trusted keys for issuer_id={issuer_id}"))?;

    match sig_obj.get("payload_version").and_then(|v| v.as_u64()) {
        Some(PAYLOAD_VERSION_V3) => {
            // Strict path: the record names its algorithm and key id; exactly that key verifies it.
            let alg = sig_obj.get("alg").and_then(|v| v.as_str()).unwrap_or("");
            if !ALLOWED_SIGNATURE_ALGS.contains(&alg) {
                return Err(format!("unsupported signature alg {alg:?}"));
            }
            let kid = sig_obj
                .get("kid")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if !is_kid(&kid) {
                return Err("signature kid must be 64 lowercase hex chars".to_string());
            }
            let signer = sig_obj
                .get("signer")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let created_raw = sig_obj
                .get("created_at_utc")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if signer.is_empty() || created_raw.is_empty() {
                return Err("signature signer and created_at_utc are required".to_string());
            }
            require_canonical_timestamp(created_raw, "created_at_utc")?;
            if let Some(e) = expires.as_deref() {
                require_canonical_timestamp(e, "expires_at_utc")?;
            }
            let expected = audit_export_signing_digest_v3(
                export,
                &issuer_id,
                signer,
                created_raw,
                expires.as_deref(),
                alg,
                &kid,
            )?;
            if recorded != expected {
                return Err("payload digest mismatch".to_string());
            }
            let matching: Vec<&VerifyingKey> = keys
                .iter()
                .filter(|vk| kid_for_verifying_key(vk) == kid)
                .collect();
            let vk = match matching.as_slice() {
                [one] => *one,
                [] => {
                    return Err(format!(
                        "no trusted key with kid {kid} for issuer_id={issuer_id}"
                    ))
                }
                _ => return Err(format!("ambiguous trusted keys for kid {kid}")),
            };
            vk.verify_strict(expected.as_bytes(), &signature)
                .map_err(|_| {
                    "ed25519 signature verification failed for the record's key".to_string()
                })?;
            Ok((
                issuer_id.clone(),
                RecordFacts {
                    version: Some(PAYLOAD_VERSION_V3),
                    kid,
                    claimed_created_at_utc: Some(created_raw.to_string()),
                    claimed_expires_at_utc: expires,
                },
            ))
        }
        Some(PAYLOAD_VERSION_V2) => {
            let signer = sig_obj
                .get("signer")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let created_raw = sig_obj
                .get("created_at_utc")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if signer.is_empty() || created_raw.is_empty() {
                return Err("signature signer and created_at_utc are required".to_string());
            }
            parse_rfc3339_utc(created_raw)?;
            let expected = audit_export_signing_digest_v2(
                export,
                &issuer_id,
                signer,
                created_raw,
                expires.as_deref(),
            )?;
            if recorded != expected {
                return Err("payload digest mismatch".to_string());
            }
            let kid = legacy_trial_kid(keys, expected.as_bytes(), &signature)?;
            Ok((
                issuer_id.clone(),
                RecordFacts {
                    version: Some(PAYLOAD_VERSION_V2),
                    kid,
                    claimed_created_at_utc: Some(created_raw.to_string()),
                    claimed_expires_at_utc: expires,
                },
            ))
        }
        None => {
            // Legacy v1: covers the content only; it carries no signed expiry or creation time.
            if expires.is_some() {
                return Err(
                    "legacy signature cannot carry an expiry (its metadata is not signed)"
                        .to_string(),
                );
            }
            let expected = audit_export_payload_digest_sha256_hex(export);
            if recorded != expected {
                return Err("payload digest mismatch".to_string());
            }
            let kid = legacy_trial_kid(keys, expected.as_bytes(), &signature)?;
            Ok((
                issuer_id.clone(),
                RecordFacts {
                    version: None,
                    kid,
                    claimed_created_at_utc: None,
                    claimed_expires_at_utc: None,
                },
            ))
        }
        Some(other) => Err(format!("unsupported signature payload_version {other}")),
    }
}

/// Legacy path only: find the key by trial and return its kid.
fn legacy_trial_kid(
    keys: &[VerifyingKey],
    message: &[u8],
    sig: &Signature,
) -> Result<String, String> {
    for vk in keys.iter() {
        if vk.verify(message, sig).is_ok() {
            return Ok(kid_for_verifying_key(vk));
        }
    }
    Err("ed25519 verify failed".to_string())
}

/// Verify an export at the current time (live use). Returns the verified issuer id.
///
/// Requires one valid signature by a trusted, non-revoked key, and a claimed expiry (if any)
/// that has not passed. Revoked keys are refused whatever time they claim.
pub fn verify_audit_export_ed25519_signature(
    export: &Value,
    trust: &PolicyTrustStore,
    expected_issuer_id: Option<&str>,
) -> Result<String, String> {
    validate_signed_audit_export_integrity(export)?;
    let sigs = export
        .get("signatures")
        .and_then(|v| v.as_array())
        .filter(|a| !a.is_empty())
        .ok_or_else(|| "export is unsigned (signatures missing or empty)".to_string())?;
    let now = chrono::Utc::now();
    let mut last_err = "no valid export signature found".to_string();
    for s in sigs {
        match check_export_record(export, s, trust, expected_issuer_id) {
            Ok((issuer, facts)) => {
                if let Some(exp) = facts.claimed_expires_at_utc.as_deref() {
                    match expired_at(exp, now) {
                        Ok(false) => {}
                        Ok(true) => {
                            last_err = format!("signature expired at {exp}");
                            continue;
                        }
                        Err(e) => {
                            last_err = e;
                            continue;
                        }
                    }
                }
                if let Err(e) = enforce_key_window(trust, &issuer, &facts.kid, now) {
                    last_err = e;
                    continue;
                }
                if is_key_revoked(trust, &issuer, &facts.kid) {
                    last_err = format!(
                        "key {} is revoked; signatures by this key are refused",
                        facts.kid
                    );
                    continue;
                }
                return Ok(issuer);
            }
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

/// Archival check: one report per record. Does not decide. Expiry is not applied, and no claimed
/// time is presented as verified. See `RecordReport::status`.
pub fn check_audit_export_archival(
    export: &Value,
    trust: &PolicyTrustStore,
    timestamp: Option<&crate::policy_signing::TimestampTrustConfig>,
) -> Result<Vec<RecordReport>, String> {
    validate_signed_audit_export_integrity(export)?;
    let sigs = export
        .get("signatures")
        .and_then(|v| v.as_array())
        .filter(|a| !a.is_empty())
        .ok_or_else(|| "export is unsigned (signatures missing or empty)".to_string())?;
    Ok(sigs
        .iter()
        .enumerate()
        .map(
            |(index, s)| match check_export_record(export, s, trust, None) {
                Ok((issuer, facts)) => {
                    let mut report = RecordReport::from_facts(index, &issuer, facts, trust);
                    let sig_value = s
                        .get("signature")
                        .and_then(|v| v.get("value"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    // A malformed timestamp object is reported as such; it never yields a time.
                    let ts: Result<Option<crate::policy_signing::TimestampRecordV1>, String> =
                        match s.get("timestamp") {
                            None | Some(Value::Null) => Ok(None),
                            Some(v) => serde_json::from_value(v.clone())
                                .map(Some)
                                .map_err(|e| format!("timestamp malformed: {e}")),
                        };
                    match ts {
                        Ok(ts) => {
                            apply_timestamp(&mut report, trust, sig_value, ts.as_ref(), timestamp)
                        }
                        Err(e) => report.timestamp_reason = Some(e),
                    }
                    report
                }
                Err(e) => {
                    let issuer = s.get("issuer_id").and_then(|v| v.as_str()).unwrap_or("");
                    let version = s.get("payload_version").and_then(|v| v.as_u64());
                    RecordReport::invalid(index, version, issuer, e)
                }
            },
        )
        .collect())
}

pub fn sign_audit_export_ed25519(
    export: &mut Value,
    issuer_id: &str,
    signer: &str,
    signing_key: &SigningKey,
    created_at_utc: &str,
    expires_at_utc: Option<&str>,
) -> Result<(), String> {
    validate_signed_audit_export_integrity(export)?;
    // Signing normalizes the times to the canonical UTC form; verification accepts only that form.
    let created_c = canonical_utc_timestamp(created_at_utc)?;
    let expires_c = match expires_at_utc {
        Some(e) => Some(canonical_utc_timestamp(e)?),
        None => None,
    };
    let kid = kid_for_verifying_key(&signing_key.verifying_key());
    let digest = audit_export_signing_digest_v3(
        export,
        issuer_id,
        signer,
        &created_c,
        expires_c.as_deref(),
        ALG_ED25519,
        &kid,
    )?;
    let payload = canonical_audit_export_signing_payload(export);
    let sig_bytes = signing_key.sign(digest.as_bytes());
    let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig_bytes.to_bytes());

    let sig_record = json!({
        "kind": SIGNATURE_KIND_ED25519,
        "payload_version": PAYLOAD_VERSION_V3,
        "alg": ALG_ED25519,
        "kid": kid,
        "issuer_id": issuer_id.trim(),
        "signer": signer.trim(),
        "created_at_utc": created_c,
        "expires_at_utc": expires_c,
        "payload_digest_sha256": digest,
        "canonical_payload": sort_json_value(serde_json::to_value(&payload).expect("payload json")),
        "signature": {"encoding": "base64", "value": sig_b64},
    });

    match export.get_mut("signatures") {
        None => {
            export
                .as_object_mut()
                .expect("export object")
                .insert("signatures".to_string(), json!([sig_record]));
        }
        Some(v) => {
            let arr = v
                .as_array_mut()
                .ok_or_else(|| "export.signatures must be an array when present".to_string())?;
            arr.push(sig_record);
        }
    }
    Ok(())
}

/// Strict Ed25519 seed parse: exactly 64 hex characters (32 bytes), surrounding whitespace allowed.
/// Errors never include the input, so a malformed seed cannot leak into logs.
pub fn parse_seed_hex_strict(s: &str) -> Result<[u8; 32], String> {
    let t = s.trim();
    if t.len() != 64 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("seed must be exactly 64 hex characters (32 bytes)".to_string());
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&t[2 * i..2 * i + 2], 16)
            .map_err(|_| "seed must be exactly 64 hex characters (32 bytes)".to_string())?;
    }
    Ok(out)
}

/// Read a seed from a file. On Unix the file must not be readable by group or others.
pub fn read_seed_hex_file(path: &std::path::Path) -> Result<[u8; 32], String> {
    let meta =
        std::fs::metadata(path).map_err(|e| format!("cannot read seed file: {}", e.kind()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(
                "seed file must not be readable by group or others (chmod 600)".to_string(),
            );
        }
    }
    let _ = meta;
    let txt = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read seed file: {}", e.kind()))?;
    parse_seed_hex_strict(&txt)
}

/// Read one seed line from a reader (used for stdin). Input is capped at 1 KiB.
pub fn read_seed_hex_from_reader<R: std::io::Read>(reader: R) -> Result<[u8; 32], String> {
    use std::io::Read;
    let mut buf = String::new();
    reader
        .take(1024)
        .read_to_string(&mut buf)
        .map_err(|e| format!("cannot read seed from stdin: {}", e.kind()))?;
    parse_seed_hex_strict(&buf)
}

pub fn signing_key_from_seed(seed: &[u8; 32]) -> SigningKey {
    SigningKey::from_bytes(seed)
}

pub fn verifying_key_from_seed(seed: &[u8; 32]) -> VerifyingKey {
    SigningKey::from_bytes(seed).verifying_key()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy_signing::PolicyTrustStore;
    use std::collections::BTreeMap;

    fn minimal_export(run_id: &str) -> Value {
        let events = json!([{
            "event_id": format!("{run_id}-e1"),
            "event_type": "ai_discovery_reported",
            "ts_utc": "2026-01-01T00:00:01Z",
            "actor": "test",
            "system": "test",
            "run_id": run_id,
            "payload": {"openai": false, "transformers": false, "model_artifacts": false}
        }]);
        let events_vec: Vec<EvidenceEvent> =
            serde_json::from_value(events.clone()).expect("events");
        let events_sha = portable_evidence_digest_v1(run_id, &events_vec);
        json!({
            "ok": true,
            "schema_version": EXPORT_SCHEMA_V1,
            "policy_version": "test-policy",
            "environment": "dev",
            "run": {"run_id": run_id},
            "evidence_hashes": {
                "bundle_sha256": "a".repeat(64),
                "events_content_sha256": events_sha,
                "chain_head_record_sha256": "b".repeat(64),
                "log_chain": []
            },
            "decision": {"verdict": "BLOCKED"},
            "evidence_events": events
        })
    }

    fn trust_for_seed(seed: [u8; 32]) -> PolicyTrustStore {
        let vk = verifying_key_from_seed(&seed);
        let pk_b64 = base64::engine::general_purpose::STANDARD.encode(vk.as_bytes());
        let mut map = BTreeMap::new();
        map.insert("aigov-export-signer".to_string(), vec![vk]);
        let _ = pk_b64;
        PolicyTrustStore {
            ed25519_pubkeys: map,
            revoked_keys: Default::default(),
            max_active_days: Default::default(),
            activations: Default::default(),
        }
    }

    #[test]
    fn sign_and_verify_roundtrip() {
        let seed = [0x22; 32];
        let sk = signing_key_from_seed(&seed);
        let trust = trust_for_seed(seed);
        let mut export = minimal_export("run-sign-test");
        sign_audit_export_ed25519(
            &mut export,
            "aigov-export-signer",
            "test",
            &sk,
            "2026-01-01T00:00:00Z",
            None,
        )
        .expect("sign");
        let issuer = verify_audit_export_ed25519_signature(&export, &trust, None).expect("verify");
        assert_eq!(issuer, "aigov-export-signer");
    }
}
