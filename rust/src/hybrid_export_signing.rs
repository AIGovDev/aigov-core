//! Detached, opt-in signatures for audit exports. Both algorithms are mandatory.
//! Trust is supplied by the verifier, never by the envelope.

use aws_lc_rs::signature::{
    KeyPair, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_65, ML_DSA_65_SIGNING,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::audit_export_signing::{document_digest_sha256, validate_signed_audit_export_integrity};
use crate::canonical_json::{canonical_json_bytes, sha256_hex_bytes};
use crate::policy_signing::{canonical_utc_timestamp, parse_rfc3339_utc};

const SCHEMA: &str = "aigov.hybrid-audit-export.v1";
const DOMAIN: &[u8] = b"AIGOV-HYBRID-AUDIT-EXPORT-V1\0";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridExportTrust {
    pub issuer_id: String,
    pub ed25519_public_key_base64: String,
    pub ml_dsa_65_public_key_base64: String,
    pub active_from_utc: String,
    pub active_until_utc: Option<String>,
    pub revoked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridExportSignature {
    pub schema: String,
    pub issuer_id: String,
    pub signer: String,
    pub created_at_utc: String,
    pub expires_at_utc: Option<String>,
    pub document_sha256: String,
    pub ed25519_kid: String,
    pub ml_dsa_65_kid: String,
    pub ed25519_signature_base64: String,
    pub ml_dsa_65_signature_base64: String,
}

fn decode(value: &str) -> Result<Vec<u8>, String> {
    STANDARD
        .decode(value)
        .map_err(|_| "invalid base64".to_string())
}

/// Strict Ed25519 verification (`verify_strict`, which refuses malleable and small-order encodings).
/// Shared with `crate::crypto_trust`; the messages are part of the hybrid contract.
pub fn ed25519_verify_strict(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    let key = VerifyingKey::from_bytes(
        public_key
            .try_into()
            .map_err(|_| "invalid Ed25519 key".to_string())?,
    )
    .map_err(|_| "invalid Ed25519 key".to_string())?;
    let sig =
        Signature::from_slice(signature).map_err(|_| "invalid Ed25519 signature".to_string())?;
    key.verify_strict(message, &sig)
        .map_err(|_| "Ed25519 verification failed".to_string())
}

/// ML-DSA-65 verification (FIPS 204) through aws-lc-rs. Shared with `crate::crypto_trust`.
pub fn ml_dsa_65_verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), String> {
    UnparsedPublicKey::new(&ML_DSA_65, public_key)
        .verify(message, signature)
        .map_err(|_| "ML-DSA-65 verification failed".to_string())
}

fn metadata_message(sig: &HybridExportSignature) -> Vec<u8> {
    let metadata = json!({
        "schema": sig.schema,
        "issuer_id": sig.issuer_id,
        "signer": sig.signer,
        "created_at_utc": sig.created_at_utc,
        "expires_at_utc": sig.expires_at_utc,
        "document_sha256": sig.document_sha256,
        "ed25519_kid": sig.ed25519_kid,
        "ml_dsa_65_kid": sig.ml_dsa_65_kid
    });
    [DOMAIN, canonical_json_bytes(&metadata).as_slice()].concat()
}

fn check_label(label: &str) -> Result<(), String> {
    if label.is_empty() || label.len() > 256 || !label.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err("identifiers must be nonempty printable ASCII without spaces".to_string());
    }
    Ok(())
}

fn require_canonical_timestamp(value: &str, label: &str) -> Result<(), String> {
    // The canonical form is `YYYY-MM-DDTHH:MM:SSZ`, whole seconds. Leap seconds (`:60`) are
    // refused: Python's datetime cannot represent them, and chrono would otherwise accept `60`
    // because it formats leap seconds that way, so the round-trip check alone does not catch them.
    if value.get(17..19) == Some("60") || canonical_utc_timestamp(value)? != value {
        return Err(format!("{label} must be canonical UTC with whole seconds"));
    }
    Ok(())
}

fn check_trust(
    trust: &HybridExportTrust,
    now: DateTime<Utc>,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    check_label(&trust.issuer_id)?;
    if trust.revoked {
        return Err("hybrid key pair is revoked".to_string());
    }
    require_canonical_timestamp(&trust.active_from_utc, "active_from_utc")?;
    if now < parse_rfc3339_utc(&trust.active_from_utc)? {
        return Err("hybrid key pair is not active".to_string());
    }
    if let Some(end) = &trust.active_until_utc {
        require_canonical_timestamp(end, "active_until_utc")?;
        if now >= parse_rfc3339_utc(end)? {
            return Err("hybrid key pair has expired".to_string());
        }
    }
    let ed = decode(&trust.ed25519_public_key_base64)?;
    let ml = decode(&trust.ml_dsa_65_public_key_base64)?;
    if ed.len() != 32 || ml.len() != 1952 {
        return Err("invalid hybrid public key length".to_string());
    }
    Ok((ed, ml))
}

/// Sign using independent 32-byte seeds. The supplied trust must match both keys.
#[allow(clippy::too_many_arguments)]
pub fn sign_hybrid_export(
    export: &Value,
    trust: &HybridExportTrust,
    signer: &str,
    created_at_utc: &str,
    expires_at_utc: Option<&str>,
    ed_seed: &[u8; 32],
    ml_seed: &[u8; 32],
    now: DateTime<Utc>,
) -> Result<HybridExportSignature, String> {
    validate_signed_audit_export_integrity(export)?;
    check_label(signer)?;
    require_canonical_timestamp(created_at_utc, "created_at_utc")?;
    let ed = SigningKey::from_bytes(ed_seed);
    let ml = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, ml_seed)
        .map_err(|_| "invalid ML-DSA-65 seed".to_string())?;
    let (ed_pub, ml_pub) = check_trust(trust, now)?;
    if ed.verifying_key().as_bytes() != ed_pub.as_slice()
        || ml.public_key().as_ref() != ml_pub.as_slice()
    {
        return Err("signing keys do not match trusted pair".to_string());
    }
    let mut sig = HybridExportSignature {
        schema: SCHEMA.to_string(),
        issuer_id: trust.issuer_id.clone(),
        signer: signer.to_string(),
        created_at_utc: created_at_utc.to_string(),
        expires_at_utc: expires_at_utc.map(str::to_string),
        document_sha256: document_digest_sha256(export)?,
        ed25519_kid: sha256_hex_bytes(&ed_pub),
        ml_dsa_65_kid: sha256_hex_bytes(&ml_pub),
        ed25519_signature_base64: String::new(),
        ml_dsa_65_signature_base64: String::new(),
    };
    let message = metadata_message(&sig);
    sig.ed25519_signature_base64 = STANDARD.encode(ed.sign(&message).to_bytes());
    let mut ml_sig = vec![0; ML_DSA_65_SIGNING.signature_len()];
    let len = ml
        .sign(&message, &mut ml_sig)
        .map_err(|_| "ML-DSA-65 signing failed".to_string())?;
    ml_sig.truncate(len);
    sig.ml_dsa_65_signature_base64 = STANDARD.encode(ml_sig);
    verify_hybrid_export(export, &sig, trust, now)?;
    Ok(sig)
}

/// Verify both signatures, current trust and expiry. Never fall back to a legacy signature.
pub fn verify_hybrid_export(
    export: &Value,
    sig: &HybridExportSignature,
    trust: &HybridExportTrust,
    now: DateTime<Utc>,
) -> Result<(), String> {
    validate_signed_audit_export_integrity(export)?;
    let (ed_pub, ml_pub) = check_trust(trust, now)?;
    if sig.schema != SCHEMA || sig.issuer_id != trust.issuer_id {
        return Err("hybrid schema or issuer mismatch".to_string());
    }
    check_label(&sig.signer)?;
    require_canonical_timestamp(&sig.created_at_utc, "created_at_utc")?;
    if parse_rfc3339_utc(&sig.created_at_utc)? > now {
        return Err("signature creation time is in the future".to_string());
    }
    if let Some(expires) = &sig.expires_at_utc {
        require_canonical_timestamp(expires, "expires_at_utc")?;
        let end = parse_rfc3339_utc(expires)?;
        if end <= now || end <= parse_rfc3339_utc(&sig.created_at_utc)? {
            return Err("hybrid signature expired or invalid window".to_string());
        }
    }
    if sig.document_sha256 != document_digest_sha256(export)?
        || sig.ed25519_kid != sha256_hex_bytes(&ed_pub)
        || sig.ml_dsa_65_kid != sha256_hex_bytes(&ml_pub)
    {
        return Err("hybrid document or key identifier mismatch".to_string());
    }
    let message = metadata_message(sig);
    ed25519_verify_strict(&ed_pub, &message, &decode(&sig.ed25519_signature_base64)?)?;
    ml_dsa_65_verify(&ml_pub, &message, &decode(&sig.ml_dsa_65_signature_base64)?)
}

/// Derive raw public keys for provisioning from independently generated seeds.
pub fn hybrid_public_keys(
    ed_seed: &[u8; 32],
    ml_seed: &[u8; 32],
) -> Result<(String, String), String> {
    let ed = SigningKey::from_bytes(ed_seed);
    let ml = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, ml_seed)
        .map_err(|_| "invalid ML-DSA-65 seed".to_string())?;
    Ok((
        STANDARD.encode(ed.verifying_key().as_bytes()),
        STANDARD.encode(ml.public_key().as_ref()),
    ))
}
