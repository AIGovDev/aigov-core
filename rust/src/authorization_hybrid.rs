//! Hybrid-signed authorizations and human approvals (Phase 4).
//!
//! Three artifacts, each a trust-layer envelope (Ed25519 and ML-DSA-65 both required) under its own purpose:
//! - a **human approval** (`human_approval`): an approver, scoped to a tenant, approves one tool call with one argument binding;
//! - an **execution authorization** (`execution_authorization`): Core accepts one call, linked to the approval that allowed it;
//! - a **revocation** (`authorization_revocation`): a tenant-scoped list of authorization ids that are revoked from an effective time.
//!
//! Verification is fail closed and checks, in this order: purpose and schema; the hybrid signature with the key valid at the verifier's
//! key time; the signing key's tenant scope; the binding to the requested action (tenant, tool, argument digest, executor audience);
//! expiry; revocation; replay (an authorization id already consumed); and the linked approval, which must itself verify and must not
//! expire before the authorization does. The verifier passes its own clock as `now` and `key_time`.
//!
//! Replay protection across consumption is the caller's job at commit time (see `pg_ledger`): this module reports `authorization_replayed`
//! for ids the caller says are consumed, and the caller is responsible for consuming atomically with the ledger append.

use crate::crypto_trust::{
    key_covers_tenants, key_for_envelope, payload_digest, sign_envelope,
    verify_envelope_with_key_time, Reason, SignRequest, TrustStore,
};
use crate::ledger_checkpoint::CheckpointSigner;
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;

pub const APPROVAL_SCHEMA: &str = "aigov.human_approval.v1";
pub const APPROVAL_PURPOSE: &str = "human_approval";
pub const AUTH_SCHEMA: &str = "aigov.execution_authorization.v2";
pub const AUTH_PURPOSE: &str = "execution_authorization";
pub const REVOCATION_SCHEMA: &str = "aigov.authorization_revocation.v1";
pub const REVOCATION_PURPOSE: &str = "authorization_revocation";
pub const APPROVAL_REVOCATION_SCHEMA: &str = "aigov.approval_revocation.v1";
pub const APPROVAL_REVOCATION_PURPOSE: &str = "approval_revocation";

/// A signed artifact: the envelope and the payload it signs.
#[derive(Debug, Clone, PartialEq)]
pub struct Signed {
    pub envelope: Value,
    pub payload: Value,
}

/// The call the executor is about to run. Everything the authorization must match.
#[derive(Debug, Clone, Copy)]
pub struct Action<'a> {
    pub tenant: &'a str,
    pub tool_name: &'a str,
    pub args_binding_hash: &'a str,
    pub executor_audience: &'a str,
}

/// The digest that binds an authorization to one argument set: SHA-256 of the canonical JSON of the arguments.
pub fn args_binding(args: &Value) -> Result<String, String> {
    payload_digest(args).map_err(|e| e.reason.as_str().to_string())
}

fn check_time(value: &str) -> Result<DateTime<Utc>, String> {
    value.parse().map_err(|_| "malformed timestamp".to_string())
}

fn sign_as(purpose: &str, payload: &Value, s: &CheckpointSigner) -> Result<Signed, String> {
    let envelope = sign_envelope(&SignRequest {
        purpose,
        issuer_id: s.issuer_id,
        signer: s.signer,
        created_at_utc: s.created_at_utc,
        expires_at_utc: None,
        payload,
        ed25519_seed: s.ed25519_seed,
        ml_dsa_65_seed: s.ml_dsa_65_seed,
        trust: s.trust,
        now: s.now,
        profile: "hybrid-v1",
        policy_bundle_digest: None,
    })
    .map_err(|e| format!("refused: {}", e.reason.as_str()))?;
    // The signer refuses an artifact its own key does not cover for the tenant it names: a mis-scoped artifact is never produced.
    if let Some(tenant) = payload["tenant_id"].as_str() {
        tenant_scope(s.trust, &envelope, tenant)?;
    }
    Ok(Signed {
        envelope,
        payload: payload.clone(),
    })
}

/// The key that signed an envelope must be scoped to the tenant the payload names.
fn tenant_scope(trust: &TrustStore, envelope: &Value, tenant: &str) -> Result<(), String> {
    let key = key_for_envelope(trust, envelope)
        .ok_or_else(|| "signing key is not in the trust root".to_string())?;
    key_covers_tenants(key, &[tenant.to_string()]).map_err(|_| "tenant_not_covered".to_string())
}

fn verify_envelope_checked(
    s: &Signed,
    purpose: &str,
    schema: &str,
    trust: &TrustStore,
    now: DateTime<Utc>,
    key_time: DateTime<Utc>,
) -> Result<(), String> {
    if s.envelope["purpose"].as_str() != Some(purpose) {
        return Err(format!("not signed for the {purpose} purpose"));
    }
    if s.payload["schema"].as_str() != Some(schema) {
        return Err(format!("unknown schema for {purpose}"));
    }
    let r = verify_envelope_with_key_time(
        &s.envelope,
        &s.payload,
        trust,
        now,
        &["hybrid-v1"],
        None,
        Some(key_time),
    );
    if r != Reason::Ok {
        return Err(r.as_str().to_string());
    }
    let tenant = s.payload["tenant_id"].as_str().unwrap_or_default();
    tenant_scope(trust, &s.envelope, tenant)
}

// ------------------------------------------------------------------ human approvals

pub fn build_approval(
    approval_id: &str,
    tenant: &str,
    approver_id: &str,
    tool_name: &str,
    args_binding_hash: &str,
    approved_at_utc: &str,
    expires_at_utc: &str,
) -> Value {
    json!({
        "schema": APPROVAL_SCHEMA,
        "approval_id": approval_id,
        "tenant_id": tenant,
        "approver_id": approver_id,
        "tool_name": tool_name,
        "args_binding_hash": args_binding_hash,
        "approved_at_utc": approved_at_utc,
        "expires_at_utc": expires_at_utc,
    })
}

pub fn sign_approval(payload: &Value, s: &CheckpointSigner) -> Result<Signed, String> {
    sign_as(APPROVAL_PURPOSE, payload, s)
}

/// A human approval must be valid for this exact call, now, and be signed by an approver key scoped to the tenant.
pub fn verify_approval(
    a: &Signed,
    trust: &TrustStore,
    now: DateTime<Utc>,
    key_time: DateTime<Utc>,
    action: &Action,
) -> Result<(), String> {
    verify_envelope_checked(a, APPROVAL_PURPOSE, APPROVAL_SCHEMA, trust, now, key_time)
        .map_err(|e| format!("approval: {e}"))?;
    let p = &a.payload;
    if p["tenant_id"].as_str() != Some(action.tenant) {
        return Err("approval: tenant_mismatch".to_string());
    }
    if p["tool_name"].as_str() != Some(action.tool_name) {
        return Err("approval: action_mismatch".to_string());
    }
    if p["args_binding_hash"].as_str() != Some(action.args_binding_hash) {
        return Err("approval: argument_mismatch".to_string());
    }
    if check_time(p["approved_at_utc"].as_str().unwrap_or_default())? > now {
        return Err("approval: not_yet_valid".to_string());
    }
    if now >= check_time(p["expires_at_utc"].as_str().unwrap_or_default())? {
        return Err("approval: approval_expired".to_string());
    }
    Ok(())
}

// ------------------------------------------------------------------ authorizations

/// The fields of an authorization, named, so the builder takes one value rather than nine positional strings.
#[derive(Debug, Clone, Copy)]
pub struct AuthorizationFields<'a> {
    pub authorization_id: &'a str,
    pub tenant: &'a str,
    pub run_id: &'a str,
    pub tool_name: &'a str,
    pub args_binding_hash: &'a str,
    pub executor_audience: &'a str,
    pub approval_id: &'a str,
    pub issued_at_utc: &'a str,
    pub expires_at_utc: &'a str,
    /// The fencing epoch the authorization was issued under, when fencing is configured on the issuing Core (I5). Absent otherwise,
    /// so an authorization issued without fencing keeps its exact signed bytes.
    pub fencing_epoch: Option<u64>,
}

pub fn build_authorization(f: &AuthorizationFields) -> Value {
    let mut payload = json!({
        "schema": AUTH_SCHEMA,
        "authorization_id": f.authorization_id,
        "tenant_id": f.tenant,
        "run_id": f.run_id,
        "tool_name": f.tool_name,
        "args_binding_hash": f.args_binding_hash,
        "executor_audience": f.executor_audience,
        "approval_id": f.approval_id,
        "issued_at_utc": f.issued_at_utc,
        "expires_at_utc": f.expires_at_utc,
    });
    if let Some(epoch) = f.fencing_epoch {
        payload["fencing_epoch"] = json!(epoch);
    }
    payload
}

pub fn sign_authorization(payload: &Value, s: &CheckpointSigner) -> Result<Signed, String> {
    sign_as(AUTH_PURPOSE, payload, s)
}

/// The verifier's times: `now` is its clock; `key_time` is the instant a key must have been valid at (see `crypto_trust`).
#[derive(Debug, Clone, Copy)]
pub struct Times {
    pub now: DateTime<Utc>,
    pub key_time: DateTime<Utc>,
}

/// What is already known to be revoked or already consumed. The caller supplies it from its own records.
#[derive(Debug, Clone, Default)]
pub struct KnownState {
    pub revoked: HashSet<String>,
    pub consumed: HashSet<String>,
    /// Approval ids revoked for the tenant as of the verifier time (aigov.approval_revocation.v1).
    pub revoked_approvals: HashSet<String>,
    /// The current fencing authority epoch, read from the quorum by the verifier. `None` when fencing is not configured (I5, I6).
    pub current_epoch: Option<u64>,
}

/// Verify an authorization for a call, given the approval it names. Returns the authorization id on acceptance.
pub fn verify_authorization(
    a: &Signed,
    approval: &Signed,
    trust: &TrustStore,
    times: Times,
    action: &Action,
    state: &KnownState,
) -> Result<String, String> {
    let Times { now, key_time } = times;
    let (revoked, consumed) = (&state.revoked, &state.consumed);
    verify_envelope_checked(a, AUTH_PURPOSE, AUTH_SCHEMA, trust, now, key_time)?;
    let p = &a.payload;
    let id = p["authorization_id"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    if p["tenant_id"].as_str() != Some(action.tenant) {
        return Err("tenant_mismatch".to_string());
    }
    if p["tool_name"].as_str() != Some(action.tool_name) {
        return Err("action_mismatch".to_string());
    }
    if p["args_binding_hash"].as_str() != Some(action.args_binding_hash) {
        return Err("argument_mismatch".to_string());
    }
    if p["executor_audience"].as_str() != Some(action.executor_audience) {
        return Err("audience_mismatch".to_string());
    }
    if check_time(p["issued_at_utc"].as_str().unwrap_or_default())? > now {
        return Err("not_yet_valid".to_string());
    }
    let expires = check_time(p["expires_at_utc"].as_str().unwrap_or_default())?;
    if now >= expires {
        return Err("authorization_expired".to_string());
    }
    // Fencing (I5, I6): with fencing configured the epoch must be present and equal to the current authority epoch. Without fencing
    // an epoch is refused, since this node cannot confirm it.
    match (state.current_epoch, p.get("fencing_epoch")) {
        (None, None) => {}
        (None, Some(_)) => return Err("fencing_unconfigured".to_string()),
        (Some(_), None) => return Err("fencing_epoch_missing".to_string()),
        (Some(current), Some(epoch)) if epoch.as_u64() == Some(current) => {}
        (Some(_), Some(_)) => return Err("fencing_epoch_stale".to_string()),
    }
    if revoked.contains(&id) {
        return Err("authorization_revoked".to_string());
    }
    if consumed.contains(&id) {
        return Err("authorization_replayed".to_string());
    }
    verify_approval(approval, trust, now, key_time, action)?;
    if p["approval_id"].as_str() != approval.payload["approval_id"].as_str() {
        return Err("approval_mismatch".to_string());
    }
    let approval_id = approval.payload["approval_id"].as_str().unwrap_or_default();
    if state.revoked_approvals.contains(approval_id) {
        return Err("approval_revoked".to_string());
    }
    if expires
        > check_time(
            approval.payload["expires_at_utc"]
                .as_str()
                .unwrap_or_default(),
        )?
    {
        return Err("authorization_outlives_approval".to_string());
    }
    Ok(id)
}

// ------------------------------------------------------------------ revocations

pub fn build_revocation(
    revocation_id: &str,
    tenant: &str,
    ids: &[&str],
    effective_at_utc: &str,
) -> Value {
    json!({
        "schema": REVOCATION_SCHEMA,
        "revocation_id": revocation_id,
        "tenant_id": tenant,
        "revoked_authorization_ids": ids,
        "effective_at_utc": effective_at_utc,
    })
}

pub fn sign_revocation(payload: &Value, s: &CheckpointSigner) -> Result<Signed, String> {
    sign_as(REVOCATION_PURPOSE, payload, s)
}

/// Signs an approval revocation with the `approval_revocation` purpose.
pub fn sign_approval_revocation(payload: &Value, s: &CheckpointSigner) -> Result<Signed, String> {
    sign_as(APPROVAL_REVOCATION_PURPOSE, payload, s)
}

/// The authorization ids a revocation takes effect for, at the verifier's time. Not-yet-effective revocations contribute nothing.
pub fn revoked_ids(
    r: &Signed,
    trust: &TrustStore,
    now: DateTime<Utc>,
    key_time: DateTime<Utc>,
    tenant: &str,
) -> Result<HashSet<String>, String> {
    verify_envelope_checked(
        r,
        REVOCATION_PURPOSE,
        REVOCATION_SCHEMA,
        trust,
        now,
        key_time,
    )
    .map_err(|e| format!("revocation: {e}"))?;
    if r.payload["tenant_id"].as_str() != Some(tenant) {
        return Err("revocation: tenant_mismatch".to_string());
    }
    if check_time(r.payload["effective_at_utc"].as_str().unwrap_or_default())? > now {
        return Ok(HashSet::new());
    }
    Ok(r.payload["revoked_authorization_ids"]
        .as_array()
        .ok_or("revocation: malformed id list")?
        .iter()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect())
}

/// The approval revocation payload. Signed with the `approval_revocation` purpose by a Core key, never by the Compliance Engine.
/// The longest revocation reason persisted in the signed artifact.
pub const MAX_REVOCATION_REASON_BYTES: usize = 256;

/// An approval revocation that persists its reason (contract 4.6): a repeat of the same revocation is identified by the reason it
/// recorded, so an identical retry is a replay and a different one is a conflict. The reason is covered by the signature.
pub fn build_approval_revocation_with_reason(
    revocation_id: &str,
    tenant: &str,
    approval_ids: &[&str],
    effective_at_utc: &str,
    reason: &str,
) -> Value {
    let mut payload = build_approval_revocation(revocation_id, tenant, approval_ids, effective_at_utc);
    payload["reason"] = json!(reason);
    payload
}

pub fn build_approval_revocation(revocation_id: &str, tenant: &str, approval_ids: &[&str], effective_at_utc: &str) -> Value {
    let mut ids: Vec<&str> = approval_ids.to_vec();
    ids.sort_unstable();
    ids.dedup();
    json!({
        "schema": APPROVAL_REVOCATION_SCHEMA,
        "revocation_id": revocation_id,
        "tenant_id": tenant,
        "revoked_approval_ids": ids,
        "effective_at_utc": effective_at_utc,
    })
}

/// The approval ids an approval revocation takes effect for, at the verifier time. Not-yet-effective revocations contribute nothing.
pub fn approval_revoked_ids(r: &Signed, trust: &TrustStore, now: DateTime<Utc>, key_time: DateTime<Utc>, tenant: &str) -> Result<HashSet<String>, String> {
    verify_envelope_checked(r, APPROVAL_REVOCATION_PURPOSE, APPROVAL_REVOCATION_SCHEMA, trust, now, key_time)
        .map_err(|e| format!("approval revocation: {e}"))?;
    if r.payload["tenant_id"].as_str() != Some(tenant) {
        return Err("approval revocation: tenant_mismatch".to_string());
    }
    if check_time(r.payload["effective_at_utc"].as_str().unwrap_or_default())? > now {
        return Ok(HashSet::new());
    }
    let ids = r.payload["revoked_approval_ids"].as_array().ok_or("approval revocation: malformed id list")?;
    ids.iter()
        .map(|v| v.as_str().map(str::to_string).ok_or_else(|| "approval revocation: malformed id list".to_string()))
        .collect()
}

/// SHA-256 of canonical JSON bytes, hex. Used for receipts that bind an authorization to the event it allowed.
pub fn authorization_digest(a: &Signed) -> Result<String, String> {
    let bytes = crate::canonical_json::canonical_json_bytes(
        &json!({"envelope": a.envelope, "payload": a.payload}),
    );
    Ok(hex::encode(Sha256::digest(bytes)))
}

#[cfg(test)]
mod approval_revocation_vector_tests {
    use super::*;
    use crate::crypto_trust::load_trust;

    const VECTORS: &str = include_str!("../../contracts/approval-revocation/vectors.json");

    fn at(s: &str) -> DateTime<Utc> {
        s.parse().unwrap()
    }

    #[test]
    fn every_shared_approval_revocation_vector_matches_the_expectation() {
        let doc: Value = serde_json::from_str(VECTORS).unwrap();
        assert_eq!(doc["purpose"], APPROVAL_REVOCATION_PURPOSE);
        for case in doc["cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let trust = load_trust(&case["trust"]).unwrap();
            let now = at(case["now_utc"].as_str().unwrap());
            let tenant = case["tenant"].as_str().unwrap();
            let artifact = Signed {
                envelope: case["artifact"]["envelope"].clone(),
                payload: case["artifact"]["payload"].clone(),
            };
            let observed = match approval_revoked_ids(&artifact, &trust, now, now, tenant) {
                Ok(ids) => {
                    let mut v: Vec<String> = ids.into_iter().collect();
                    v.sort();
                    json!({"result": "revoked", "approval_ids": v})
                }
                Err(_) => json!({"result": "refused"}),
            };
            assert_eq!(observed, case["expected"], "vector {name}");
        }
    }
}
