//! Versioned approval-evidence extension of the existing `human_approved` ledger event.
//!
//! This is not a separate approval engine. `execution_authorization::approval_refusal` remains the one
//! gate: it still runs the existing checks (the approval exists, is not revoked, approves this tool call,
//! and is not already consumed under the ledger lock). For an approval that carries
//! `approval_schema = aigov.human_approval.v2`, this module adds the binding checks: tenant, run, action,
//! arguments digest, scope, subject, approver authority, policy revision, validity window, nonce, and an
//! Ed25519 signature by a trusted approver key that is not revoked.
//!
//! Replay protection is the existing ledger-backed consumption (`approval_already_consumed`), which is
//! evaluated under the ledger lock on every consequential call. Because it reads the durable ledger, it
//! holds across concurrent requests and process restarts.
//!
//! Legacy approvals keep their historical behavior by default. Set `AIGOV_APPROVAL_REQUIRE_V2=1` to refuse them.

use std::collections::HashSet;
use std::sync::OnceLock;

use base64::Engine;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::canonical_json::canonical_json_bytes;
use crate::schema::EvidenceEvent;

pub const APPROVAL_SCHEMA_V2: &str = "aigov.human_approval.v2";
const DOMAIN_PREFIX: &[u8] = b"aigov.human_approval.v2\n";
pub const DEFAULT_MAX_LIFETIME_SECONDS: i64 = 300;
pub const MAX_LIFETIME_CEILING_SECONDS: i64 = 3600;

/// Trusted approver authority. `approvers` lists the identities this issuer may approve as.
#[derive(Debug, Clone)]
pub struct TrustedApprover {
    pub issuer_id: String,
    pub approvers: HashSet<String>,
    pub keys: Vec<(String, VerifyingKey)>, // (kid, key)
    pub revoked_kids: HashSet<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ApprovalTrust {
    pub entries: Vec<TrustedApprover>,
}

/// Everything the check needs that is not in the ledger events themselves.
pub struct ApprovalContext<'a> {
    pub tenant_id: &'a str,
    pub now: DateTime<Utc>,
    /// (policy_id, digest_sha256) of every policy revision in force for this tenant.
    pub policy_digests: &'a [(String, String)],
    pub trust: &'a ApprovalTrust,
    pub require_v2: bool,
    pub max_lifetime_seconds: i64,
}

fn kid_for(public_key: &[u8]) -> String {
    hex::encode(Sha256::digest(public_key))
}

/// Parse `AIGOV_APPROVAL_TRUST_ED25519_JSON`:
/// `[{"issuer_id":"acme","approvers":["alice"],"pubkeys_base64":["..."],"revoked_kids":["<kid>"]}]`.
/// Absent or empty means no approver is trusted, so every v2 approval is refused.
pub fn parse_trust(raw: &str) -> Result<ApprovalTrust, String> {
    let t = raw.trim();
    if t.is_empty() {
        return Ok(ApprovalTrust::default());
    }
    let items: Vec<Value> =
        serde_json::from_str(t).map_err(|e| format!("invalid approval trust JSON: {e}"))?;
    let b64 = base64::engine::general_purpose::STANDARD;
    let mut entries = Vec::new();
    for (i, it) in items.iter().enumerate() {
        let issuer_id = it
            .get("issuer_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        if issuer_id.is_empty() {
            return Err(format!("approval trust[{i}].issuer_id must be non-empty"));
        }
        let approvers: HashSet<String> = it
            .get("approvers")
            .and_then(Value::as_array)
            .ok_or_else(|| format!("approval trust[{i}].approvers must be a list"))?
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
            .collect();
        let mut keys = Vec::new();
        for pk in it
            .get("pubkeys_base64")
            .and_then(Value::as_array)
            .ok_or_else(|| format!("approval trust[{i}].pubkeys_base64 must be a list"))?
        {
            let raw_key = b64
                .decode(pk.as_str().unwrap_or("").trim())
                .map_err(|_| format!("approval trust[{i}] has a public key that is not base64"))?;
            let bytes: [u8; 32] = raw_key.as_slice().try_into().map_err(|_| {
                format!("approval trust[{i}] has a public key that is not 32 bytes")
            })?;
            let key = VerifyingKey::from_bytes(&bytes)
                .map_err(|_| format!("approval trust[{i}] has an invalid Ed25519 public key"))?;
            keys.push((kid_for(&bytes), key));
        }
        let revoked_kids: HashSet<String> = it
            .get("revoked_kids")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(|s| s.trim().to_ascii_lowercase()))
                    .collect()
            })
            .unwrap_or_default();
        entries.push(TrustedApprover {
            issuer_id,
            approvers,
            keys,
            revoked_kids,
        });
    }
    Ok(ApprovalTrust { entries })
}

/// Process-wide trust, read once from the environment. A malformed value is an error for the caller,
/// which refuses the consequential call.
pub fn trust_from_env() -> Result<&'static ApprovalTrust, String> {
    static CELL: OnceLock<Result<ApprovalTrust, String>> = OnceLock::new();
    CELL.get_or_init(|| {
        parse_trust(&std::env::var("AIGOV_APPROVAL_TRUST_ED25519_JSON").unwrap_or_default())
    })
    .as_ref()
    .map_err(|e| e.clone())
}

pub fn max_lifetime_from_env() -> i64 {
    std::env::var("AIGOV_APPROVAL_MAX_LIFETIME_SECONDS")
        .ok()
        .and_then(|v| v.trim().parse::<i64>().ok())
        .filter(|v| (1..=MAX_LIFETIME_CEILING_SECONDS).contains(v))
        .unwrap_or(DEFAULT_MAX_LIFETIME_SECONDS)
}

/// Legacy approvals keep their historical behavior by default. Set `AIGOV_APPROVAL_REQUIRE_V2=1`
/// to refuse them. This is an explicit rollout gate, not a fallback for malformed v2 approvals.
pub fn require_v2_from_env() -> bool {
    matches!(
        std::env::var("AIGOV_APPROVAL_REQUIRE_V2")
            .ok()
            .as_deref()
            .map(str::trim),
        Some("1") | Some("true")
    )
}

/// The exact bytes an approver signs: domain prefix, then canonical JSON of the binding fields.
/// Every field is a string, so the bytes do not depend on number formatting.
pub fn binding_message(approval: &EvidenceEvent) -> Result<Vec<u8>, &'static str> {
    let p = &approval.payload;
    let s = |k: &str| -> Result<String, &'static str> {
        p.get(k)
            .and_then(Value::as_str)
            .map(str::to_string)
            .filter(|v| !v.is_empty())
            .ok_or("approval_fields_missing")
    };
    let binding = json!({
        "schema": APPROVAL_SCHEMA_V2,
        "approval_id": approval.event_id,
        "tenant_id": s("tenant_id")?,
        "run_id": approval.run_id,
        "subject_id": p.get("subject_id").and_then(Value::as_str).unwrap_or("").to_string(),
        "approver_id": s("approver_id")?,
        "action_id": s("action_id")?,
        "arguments_digest": s("arguments_digest")?,
        "policy_id": s("policy_id")?,
        "policy_revision_digest": s("policy_revision_digest")?,
        "scope": s("scope")?,
        "issued_at_utc": s("issued_at_utc")?,
        "expires_at_utc": s("expires_at_utc")?,
        "nonce": s("nonce")?,
        "signing_kid": s("signing_kid")?,
    });
    let mut out = DOMAIN_PREFIX.to_vec();
    out.extend_from_slice(&canonical_json_bytes(&binding));
    Ok(out)
}

fn text<'a>(e: &'a EvidenceEvent, k: &str) -> &'a str {
    e.payload.get(k).and_then(Value::as_str).unwrap_or("")
}

/// Binding checks for a v2 approval. Returns a stable reason code on refusal. Callers must have already
/// run the existing approval checks in `execution_authorization::approval_refusal_base`.
pub fn validate_v2(
    approval: &EvidenceEvent,
    call: &EvidenceEvent,
    ctx: &ApprovalContext<'_>,
    run_events: &[EvidenceEvent],
) -> Option<&'static str> {
    if text(approval, "approval_schema") != APPROVAL_SCHEMA_V2 {
        return Some("approval_schema_unsupported");
    }
    if text(approval, "approval_id") != approval.event_id {
        return Some("approval_id_mismatch");
    }
    if approval.run_id != call.run_id {
        return Some("approval_run_mismatch");
    }
    if text(approval, "tenant_id") != ctx.tenant_id {
        return Some("approval_cross_tenant");
    }
    let tool = text(call, "tool_name");
    if tool.is_empty() || text(approval, "action_id") != tool {
        return Some("approval_action_mismatch");
    }
    let args_digest = text(call, "args_binding_hash");
    if args_digest.is_empty() || text(approval, "arguments_digest") != args_digest {
        return Some("approval_arguments_modified");
    }
    if text(approval, "scope") != format!("tool:{tool}") {
        return Some("approval_scope_mismatch");
    }
    if text(approval, "subject_id") != text(call, "subject_id") {
        return Some("approval_subject_mismatch");
    }
    let issued = match DateTime::parse_from_rfc3339(text(approval, "issued_at_utc")) {
        Ok(t) => t.with_timezone(&Utc),
        Err(_) => return Some("approval_fields_missing"),
    };
    let expires = match DateTime::parse_from_rfc3339(text(approval, "expires_at_utc")) {
        Ok(t) => t.with_timezone(&Utc),
        Err(_) => return Some("approval_fields_missing"),
    };
    if expires <= issued || (expires - issued).num_seconds() > ctx.max_lifetime_seconds {
        return Some("approval_lifetime_exceeded");
    }
    if ctx.now < issued {
        return Some("approval_not_yet_valid");
    }
    if ctx.now >= expires {
        return Some("approval_expired");
    }
    let policy_id = text(approval, "policy_id");
    let revision = text(approval, "policy_revision_digest");
    if !ctx
        .policy_digests
        .iter()
        .any(|(pid, digest)| pid == policy_id && digest == revision)
    {
        return Some("approval_stale_policy_revision");
    }
    // Nonce reuse across approvals of this run. Consumption of a single approval is checked separately.
    let nonce = text(approval, "nonce");
    if run_events.iter().any(|e| {
        e.event_type == "human_approved"
            && e.event_id != approval.event_id
            && text(e, "nonce") == nonce
    }) {
        return Some("approval_nonce_reused");
    }
    let kid = text(approval, "signing_kid").to_ascii_lowercase();
    let approver = text(approval, "approver_id");
    let Some(entry) = ctx
        .trust
        .entries
        .iter()
        .find(|e| e.approvers.contains(approver))
    else {
        return Some("approval_approver_unauthorized");
    };
    if entry.revoked_kids.contains(&kid) {
        return Some("approval_key_revoked");
    }
    let Some((_, key)) = entry.keys.iter().find(|(k, _)| *k == kid) else {
        return Some("approval_key_untrusted");
    };
    let sig_raw =
        match base64::engine::general_purpose::STANDARD.decode(text(approval, "signature")) {
            Ok(b) => b,
            Err(_) => return Some("approval_signature_invalid"),
        };
    let sig_bytes: [u8; 64] = match sig_raw.as_slice().try_into() {
        Ok(b) => b,
        Err(_) => return Some("approval_signature_invalid"),
    };
    let message = match binding_message(approval) {
        Ok(m) => m,
        Err(reason) => return Some(reason),
    };
    if key
        .verify_strict(&message, &Signature::from_bytes(&sig_bytes))
        .is_err()
    {
        return Some("approval_signature_invalid");
    }
    None
}

/// The complete refusal decision for a consequential call. `None` means the call may consume the approval.
pub fn refusal(
    events: &[EvidenceEvent],
    call: &EvidenceEvent,
    ctx: &ApprovalContext<'_>,
) -> Option<&'static str> {
    if let Some(reason) = crate::execution_authorization::approval_refusal_base(events, call) {
        return Some(reason);
    }
    let want = text(call, "approval_event_id");
    let approval = events
        .iter()
        .find(|e| e.event_type == "human_approved" && e.event_id == want)?;
    if text(approval, "approval_schema").is_empty() {
        return if ctx.require_v2 {
            Some("approval_legacy_refused")
        } else {
            None
        };
    }
    validate_v2(approval, call, ctx, events)
}

/// Gate used by the ledger append path. `in_force` lists (policy_id, digest) for the tenant's policies
/// currently in force. A misconfigured trust file is an error, which the caller turns into a refusal.
pub fn refusal_for_tenant(
    events: &[EvidenceEvent],
    call: &EvidenceEvent,
    tenant_id: &str,
    in_force: &[(String, String)],
) -> Result<Option<&'static str>, String> {
    let trust = trust_from_env()?;
    let ctx = ApprovalContext {
        tenant_id,
        now: Utc::now(),
        policy_digests: in_force,
        trust,
        require_v2: require_v2_from_env(),
        max_lifetime_seconds: max_lifetime_from_env(),
    };
    Ok(refusal(events, call, &ctx))
}

/// Ingest-time check of a v2 approval. It proves the approval is well formed, validly signed by a trusted and
/// unrevoked approver key, and inside its window. Binding to a particular call happens at execution time,
/// where `refusal` runs under the ledger lock. Returns a stable reason code on refusal.
pub fn check_at_ingest(
    approval: &EvidenceEvent,
    now: DateTime<Utc>,
    trust: &ApprovalTrust,
    max_lifetime_seconds: i64,
) -> Result<(), &'static str> {
    if text(approval, "approval_id") != approval.event_id {
        return Err("approval_id_mismatch");
    }
    let message = binding_message(approval)?;
    let issued = DateTime::parse_from_rfc3339(text(approval, "issued_at_utc"))
        .map_err(|_| "approval_fields_missing")?
        .with_timezone(&Utc);
    let expires = DateTime::parse_from_rfc3339(text(approval, "expires_at_utc"))
        .map_err(|_| "approval_fields_missing")?
        .with_timezone(&Utc);
    if expires <= issued || (expires - issued).num_seconds() > max_lifetime_seconds {
        return Err("approval_lifetime_exceeded");
    }
    if now < issued {
        return Err("approval_not_yet_valid");
    }
    if now >= expires {
        return Err("approval_expired");
    }
    let kid = text(approval, "signing_kid").to_ascii_lowercase();
    let approver = text(approval, "approver_id");
    let Some(entry) = trust
        .entries
        .iter()
        .find(|e| e.approvers.contains(approver))
    else {
        return Err("approval_approver_unauthorized");
    };
    if entry.revoked_kids.contains(&kid) {
        return Err("approval_key_revoked");
    }
    let Some((_, key)) = entry.keys.iter().find(|(k, _)| *k == kid) else {
        return Err("approval_key_untrusted");
    };
    let sig_raw = base64::engine::general_purpose::STANDARD
        .decode(text(approval, "signature"))
        .map_err(|_| "approval_signature_invalid")?;
    let sig_bytes: [u8; 64] = sig_raw
        .as_slice()
        .try_into()
        .map_err(|_| "approval_signature_invalid")?;
    key.verify_strict(&message, &Signature::from_bytes(&sig_bytes))
        .map_err(|_| "approval_signature_invalid")
}

// ---------------------------------------------------------------------------------------------------------------------
// Approval lifecycle at ingest (UNVALIDATED: written without a build; see the draft PR).
//
// A `human_approved` event is a neutral decision envelope: `decision` is `approve` or `deny`. A request is identified by
// its `tool_call_id` within a run. The first decision for a request is final: a denial is terminal for that request, and a
// new request needs a new `tool_call_id`. A revocation names an existing approval, and only one revocation is recorded for
// it. These checks run under the ledger lock with the run's existing events. They grant nothing: authority is still decided
// by `execution_authorization::approval_refusal` at the consumption boundary, under the same lock.
// ---------------------------------------------------------------------------------------------------------------------

pub const DECISION_APPROVE: &str = "approve";
pub const DECISION_DENY: &str = "deny";

/// Refusal codes: `decision_invalid`, `decision_request_missing`, `request_already_decided`,
/// `revocation_target_missing`, `revocation_target_unknown`, `revocation_target_not_approval`, `revocation_already_recorded`.
pub fn check_lifecycle_at_ingest(
    run_events: &[EvidenceEvent],
    event: &EvidenceEvent,
) -> Result<(), &'static str> {
    match event.event_type.as_str() {
        "human_approved" => {
            let decision = text(event, "decision");
            if decision != DECISION_APPROVE && decision != DECISION_DENY {
                return Err("decision_invalid");
            }
            let request = text(event, "tool_call_id");
            if request.is_empty() {
                return Err("decision_request_missing");
            }
            let decided = run_events.iter().any(|e| {
                e.event_type == "human_approved"
                    && e.event_id != event.event_id
                    && text(e, "tool_call_id") == request
            });
            if decided {
                return Err("request_already_decided");
            }
            Ok(())
        }
        "human_approval_revoked" => {
            let target_id = text(event, "approval_event_id");
            if target_id.is_empty() {
                return Err("revocation_target_missing");
            }
            let Some(target) = run_events
                .iter()
                .find(|e| e.event_type == "human_approved" && e.event_id == target_id)
            else {
                return Err("revocation_target_unknown");
            };
            if text(target, "decision") != DECISION_APPROVE {
                return Err("revocation_target_not_approval");
            }
            let recorded = run_events.iter().any(|e| {
                e.event_type == "human_approval_revoked"
                    && e.event_id != event.event_id
                    && text(e, "approval_event_id") == target_id
            });
            if recorded {
                return Err("revocation_already_recorded");
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod lifecycle_ingest_tests {
    use super::*;
    use serde_json::json;

    fn ev(id: &str, kind: &str, payload: Value) -> EvidenceEvent {
        serde_json::from_value(json!({
            "event_id": id,
            "event_type": kind,
            "ts_utc": "2026-01-01T00:00:00Z",
            "actor": "approver",
            "system": "test",
            "run_id": "run-1",
            "environment": null,
            "payload": payload,
        }))
        .expect("test event")
    }

    fn approve(id: &str, tool: &str) -> EvidenceEvent {
        ev(
            id,
            "human_approved",
            json!({"decision": "approve", "tool_call_id": tool}),
        )
    }

    #[test]
    fn valid_approval_and_denial_are_accepted() {
        assert_eq!(
            check_lifecycle_at_ingest(&[], &approve("a1", "tc-1")),
            Ok(())
        );
        let deny = ev(
            "d1",
            "human_approved",
            json!({"decision": "deny", "tool_call_id": "tc-2"}),
        );
        assert_eq!(check_lifecycle_at_ingest(&[], &deny), Ok(()));
    }

    #[test]
    fn unknown_decision_and_missing_request_are_refused() {
        let bad = ev(
            "x",
            "human_approved",
            json!({"decision": "maybe", "tool_call_id": "tc-1"}),
        );
        assert_eq!(
            check_lifecycle_at_ingest(&[], &bad),
            Err("decision_invalid")
        );
        let no_request = ev("x", "human_approved", json!({"decision": "approve"}));
        assert_eq!(
            check_lifecycle_at_ingest(&[], &no_request),
            Err("decision_request_missing")
        );
    }

    #[test]
    fn a_denial_is_terminal_for_its_request() {
        let deny = ev(
            "d1",
            "human_approved",
            json!({"decision": "deny", "tool_call_id": "tc-1"}),
        );
        let later_approve = approve("a2", "tc-1");
        assert_eq!(
            check_lifecycle_at_ingest(&[deny], &later_approve),
            Err("request_already_decided")
        );
    }

    #[test]
    fn a_second_decision_for_the_same_request_is_refused() {
        let first = approve("a1", "tc-1");
        assert_eq!(
            check_lifecycle_at_ingest(&[first], &approve("a2", "tc-1")),
            Err("request_already_decided")
        );
    }

    #[test]
    fn a_retry_of_the_same_event_is_not_a_conflict() {
        let first = approve("a1", "tc-1");
        assert_eq!(check_lifecycle_at_ingest(&[first.clone()], &first), Ok(()));
    }

    #[test]
    fn revocation_needs_an_existing_approval_and_is_single() {
        let rev = ev(
            "r1",
            "human_approval_revoked",
            json!({"approval_event_id": "a1"}),
        );
        assert_eq!(
            check_lifecycle_at_ingest(&[], &rev),
            Err("revocation_target_unknown")
        );
        let a1 = approve("a1", "tc-1");
        assert_eq!(check_lifecycle_at_ingest(&[a1.clone()], &rev), Ok(()));
        let recorded = ev(
            "r0",
            "human_approval_revoked",
            json!({"approval_event_id": "a1"}),
        );
        assert_eq!(
            check_lifecycle_at_ingest(&[a1, recorded], &rev),
            Err("revocation_already_recorded")
        );
    }

    #[test]
    fn revoking_a_denial_is_refused() {
        let deny = ev(
            "d1",
            "human_approved",
            json!({"decision": "deny", "tool_call_id": "tc-1"}),
        );
        let rev = ev(
            "r1",
            "human_approval_revoked",
            json!({"approval_event_id": "d1"}),
        );
        assert_eq!(
            check_lifecycle_at_ingest(&[deny], &rev),
            Err("revocation_target_not_approval")
        );
    }
}
