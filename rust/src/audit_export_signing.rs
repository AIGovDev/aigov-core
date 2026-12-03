//! Ed25519 signing and verification for ``aigov.audit_export.v1`` documents.

use crate::bundle::portable_evidence_digest_v1;
use crate::canonical_json::{canonical_json_bytes, sha256_hex_bytes, sort_json_value};
use crate::policy_signing::{
    check_not_expired, check_not_revoked, is_kid, kid_for_verifying_key, parse_rfc3339_utc,
    PolicyTrustStore, ALG_ED25519, ALLOWED_SIGNATURE_ALGS,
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
/// Floating-point numbers are refused: the Rust and Python serializers may format them differently.
pub fn document_digest_sha256(export: &Value) -> Result<String, String> {
    fn reject_floats(v: &Value) -> Result<(), String> {
        match v {
            Value::Number(n) if !n.is_i64() && !n.is_u64() => {
                Err("signed exports must not contain floating-point numbers".to_string())
            }
            Value::Array(a) => a.iter().try_for_each(reject_floats),
            Value::Object(o) => o.values().try_for_each(reject_floats),
            _ => Ok(()),
        }
    }
    let mut doc = export.clone();
    if let Some(obj) = doc.as_object_mut() {
        obj.remove("signatures");
    }
    reject_floats(&doc)?;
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
    let run_id = export_run_id(export).ok_or_else(|| "run.run_id is missing or empty".to_string())?;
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

pub fn validate_signed_audit_export_integrity(export: &Value) -> Result<AuditExportSigningPayload, String> {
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

/// Legacy (v1/v2) verification of the single record in `export["signatures"]`. Key found by trial.
fn verify_legacy_export_records(
    export: &Value,
    trust: &PolicyTrustStore,
    expected_issuer_id: Option<&str>,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<String, String> {
    validate_signed_audit_export_integrity(export)?;

    let sigs = export
        .get("signatures")
        .and_then(|v| v.as_array())
        .filter(|a| !a.is_empty())
        .ok_or_else(|| "export is unsigned (signatures missing or empty)".to_string())?;

    let mut last_err = "no valid export signature found".to_string();
    for s in sigs {
        let Some(sig_obj) = s.as_object() else {
            last_err = "signature record must be an object".to_string();
            continue;
        };
        if sig_obj.get("kind").and_then(|v| v.as_str()) != Some(SIGNATURE_KIND_ED25519) {
            last_err = "unsupported signature kind".to_string();
            continue;
        }
        let issuer_id = sig_obj
            .get("issuer_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        if issuer_id.is_empty() {
            last_err = "signature issuer_id missing".to_string();
            continue;
        }
        if let Some(expected) = expected_issuer_id {
            if expected.trim() != issuer_id {
                last_err = format!("signature issuer_id {issuer_id} does not match expected {expected}");
                continue;
            }
        }

        // Recompute the digest from the record's own metadata. Any change to signer, creation
        // time or expiry changes the digest and fails the check.
        let expires_field = sig_obj.get("expires_at_utc").cloned().unwrap_or(Value::Null);
        let expires: Option<String> = match &expires_field {
            Value::Null => None,
            Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
            _ => {
                last_err = "signature expires_at_utc must be a non-empty string or null".to_string();
                continue;
            }
        };
        let version = sig_obj.get("payload_version").and_then(|v| v.as_u64());
        let expected_digest = match version {
            Some(PAYLOAD_VERSION_V2) => {
                let signer = sig_obj.get("signer").and_then(|v| v.as_str()).unwrap_or("").trim();
                let created = sig_obj
                    .get("created_at_utc")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim();
                if signer.is_empty() || created.is_empty() {
                    last_err = "signature signer and created_at_utc are required".to_string();
                    continue;
                }
                match audit_export_signing_digest_v2(export, issuer_id, signer, created, expires.as_deref()) {
                    Ok(d) => d,
                    Err(e) => {
                        last_err = e;
                        continue;
                    }
                }
            }
            None => {
                // Legacy (v1) records do not cover expiry, so an expiry on them cannot be trusted.
                if expires.is_some() {
                    last_err = "legacy signature cannot carry an expiry (its metadata is not signed)".to_string();
                    continue;
                }
                audit_export_payload_digest_sha256_hex(export)
            }
            Some(other) => {
                last_err = format!("unsupported signature payload_version {other}");
                continue;
            }
        };

        let recorded = sig_obj
            .get("payload_digest_sha256")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if recorded != expected_digest {
            last_err = "payload digest mismatch".to_string();
            continue;
        }

        let sig = sig_obj.get("signature").and_then(|v| v.as_object());
        let Some(sig) = sig else {
            last_err = "signature object missing".to_string();
            continue;
        };
        if sig.get("encoding").and_then(|v| v.as_str()) != Some("base64") {
            last_err = "unsupported signature encoding".to_string();
            continue;
        }
        let sig_b64 = sig.get("value").and_then(|v| v.as_str()).unwrap_or("").trim();
        if sig_b64.is_empty() {
            last_err = "signature value empty".to_string();
            continue;
        }
        let sig_bytes = base64::engine::general_purpose::STANDARD
            .decode(sig_b64)
            .map_err(|e| format!("invalid signature base64: {e}"))?;
        let signature = Signature::from_slice(sig_bytes.as_slice())
            .map_err(|e| format!("invalid ed25519 signature bytes: {e}"))?;

        let keys = match trust.ed25519_pubkeys.get(issuer_id) {
            Some(k) => k,
            None => {
                last_err = format!("no trusted keys for issuer_id={issuer_id}");
                continue;
            }
        };
        let mut signature_ok = false;
        let mut kid_found = String::new();
        for vk in keys {
            if vk.verify(expected_digest.as_bytes(), &signature).is_ok() {
                signature_ok = true;
                kid_found = kid_for_verifying_key(vk);
                break;
            }
        }
        if !signature_ok {
            last_err = "ed25519 verify failed".to_string();
            continue;
        }
        // Revocation is judged on the key that verified the record. v2 records carry a creation
        // time; a v1 record carries none, so it is refused for a revoked key.
        let created_for_revocation = match version {
            Some(PAYLOAD_VERSION_V2) => {
                match parse_rfc3339_utc(sig_obj.get("created_at_utc").and_then(|v| v.as_str()).unwrap_or("")) {
                    Ok(t) => Some(t),
                    Err(e) => {
                        last_err = e;
                        continue;
                    }
                }
            }
            _ => None,
        };
        if let Err(e) = check_not_revoked(trust, issuer_id, &kid_found, created_for_revocation) {
            last_err = e;
            continue;
        }

        if let Some(exp) = expires.as_deref() {
            let exp_time = match chrono::DateTime::parse_from_rfc3339(exp) {
                Ok(t) => t.with_timezone(&chrono::Utc),
                Err(_) => {
                    last_err = "signature expires_at_utc is not RFC 3339".to_string();
                    continue;
                }
            };
            if now >= exp_time {
                last_err = format!("signature expired at {exp}");
                continue;
            }
        }
        return Ok(issuer_id.to_string());
    }
    Err(last_err)
}

/// Verify an export at the current time (live use). Returns the verified issuer id.
pub fn verify_audit_export_ed25519_signature(
    export: &Value,
    trust: &PolicyTrustStore,
    expected_issuer_id: Option<&str>,
) -> Result<String, String> {
    verify_audit_export_ed25519_signature_as_of(export, trust, expected_issuer_id, chrono::Utc::now())
}

/// Verify an export with an explicit reference time for expiry. Archival verification passes the
/// record's creation time: the question is whether the signature was valid when it was made.
pub fn verify_audit_export_ed25519_signature_as_of(
    export: &Value,
    trust: &PolicyTrustStore,
    expected_issuer_id: Option<&str>,
    as_of: chrono::DateTime<chrono::Utc>,
) -> Result<String, String> {
    validate_signed_audit_export_integrity(export)?;
    let sigs = export
        .get("signatures")
        .and_then(|v| v.as_array())
        .filter(|a| !a.is_empty())
        .ok_or_else(|| "export is unsigned (signatures missing or empty)".to_string())?;

    let mut last_err = "no valid export signature found".to_string();
    for s in sigs {
        let result = if s.get("payload_version").and_then(|v| v.as_u64()) == Some(PAYLOAD_VERSION_V3) {
            verify_v3_export_record(export, s, trust, expected_issuer_id, as_of)
        } else {
            let mut single = export.clone();
            if let Some(obj) = single.as_object_mut() {
                obj.insert("signatures".to_string(), json!([s]));
            }
            verify_legacy_export_records(&single, trust, expected_issuer_id, as_of)
        };
        match result {
            Ok(issuer) => return Ok(issuer),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

/// Strict v3 path: the record names its algorithm and key id; exactly that key verifies it.
fn verify_v3_export_record(
    export: &Value,
    record: &Value,
    trust: &PolicyTrustStore,
    expected_issuer_id: Option<&str>,
    as_of: chrono::DateTime<chrono::Utc>,
) -> Result<String, String> {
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
    let signer = sig_obj.get("signer").and_then(|v| v.as_str()).unwrap_or("").trim();
    let created_raw = sig_obj
        .get("created_at_utc")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if signer.is_empty() || created_raw.is_empty() {
        return Err("signature signer and created_at_utc are required".to_string());
    }
    let created = parse_rfc3339_utc(created_raw)?;
    let expires: Option<String> = match sig_obj.get("expires_at_utc") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Some(_) => return Err("signature expires_at_utc must be a non-empty string or null".to_string()),
    };

    let expected = audit_export_signing_digest_v3(
        export,
        &issuer_id,
        signer,
        created_raw,
        expires.as_deref(),
        alg,
        &kid,
    )?;
    let recorded = sig_obj
        .get("payload_digest_sha256")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if recorded != expected {
        return Err("payload digest mismatch".to_string());
    }

    check_not_expired(expires.as_deref(), as_of)?;
    check_not_revoked(trust, &issuer_id, &kid, Some(created))?;

    let sig = sig_obj
        .get("signature")
        .and_then(|v| v.as_object())
        .ok_or_else(|| "signature object missing".to_string())?;
    if sig.get("encoding").and_then(|v| v.as_str()) != Some("base64") {
        return Err("unsupported signature encoding".to_string());
    }
    let sig_b64 = sig.get("value").and_then(|v| v.as_str()).unwrap_or("").trim();
    if sig_b64.is_empty() {
        return Err("signature value empty".to_string());
    }
    let sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(sig_b64)
        .map_err(|e| format!("invalid signature base64: {e}"))?;
    let signature = Signature::from_slice(sig_bytes.as_slice())
        .map_err(|e| format!("invalid ed25519 signature bytes: {e}"))?;

    let keys = trust
        .ed25519_pubkeys
        .get(&issuer_id)
        .ok_or_else(|| format!("no trusted keys for issuer_id={issuer_id}"))?;
    let matching: Vec<&VerifyingKey> = keys
        .iter()
        .filter(|vk| kid_for_verifying_key(vk) == kid)
        .collect();
    let vk = match matching.as_slice() {
        [one] => *one,
        [] => return Err(format!("no trusted key with kid {kid} for issuer_id={issuer_id}")),
        _ => return Err(format!("ambiguous trusted keys for kid {kid}")),
    };
    vk.verify_strict(expected.as_bytes(), &signature)
        .map_err(|_| "ed25519 signature verification failed for the record's key".to_string())?;
    Ok(issuer_id)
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
    parse_rfc3339_utc(created_at_utc)?;
    if let Some(e) = expires_at_utc {
        parse_rfc3339_utc(e)?;
    }
    let kid = kid_for_verifying_key(&signing_key.verifying_key());
    let digest = audit_export_signing_digest_v3(
        export,
        issuer_id,
        signer,
        created_at_utc,
        expires_at_utc,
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
        "created_at_utc": created_at_utc.trim(),
        "expires_at_utc": expires_at_utc.map(|e| e.trim()),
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
    let meta = std::fs::metadata(path)
        .map_err(|e| format!("cannot read seed file: {}", e.kind()))?;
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
