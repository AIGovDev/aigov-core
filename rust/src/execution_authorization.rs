//! Retired: the Ed25519 execution-authorization signer and its issuance modes.
//!
//! Core no longer signs an execution authorization with a configured Ed25519 seed or key registry. A consequential operation is
//! authorized only by a hybrid authorization (`approval_api`, `/v1/authorizations`). Startup refuses the retired variables
//! (`refuse_retired_signing_configuration`), so no legacy signer can be configured. What remains here: the refusal gate for the
//! approval-evidence binding (`approval_refusal`), the startup refusal with its tests, and the approval regression tests.
//! The retired signer's own tests were removed with it; the retirement refusal tests below cover its configuration.
use serde_json::Value;


pub const RETIRED_SIGNING_ENV: &[&str] = &[
    "AIGOV_EXECUTION_AUTH_SIGNING_SEED_HEX",
    "AIGOV_EXECUTION_AUTH_SIGNING_SEEDS_DIR",
    "AIGOV_EXECUTION_AUTH_KEY_ID",
    "AIGOV_EXECUTION_AUTH_TTL_SECONDS",
    "AIGOV_KEY_REGISTRY_PATH",
    "AIGOV_KEY_REGISTRY_TRUST_FILE",
    "AIGOV_KEY_REGISTRY_ANCHOR_URL",
];

/// The retired variables that are set to a non-empty value, read through `lookup`. Pure, so it is tested without the process environment.
pub fn retired_signing_variables_set(lookup: impl Fn(&str) -> Option<String>) -> Vec<&'static str> {
    RETIRED_SIGNING_ENV
        .iter()
        .copied()
        .filter(|k| lookup(k).is_some_and(|v| !v.trim().is_empty()))
        .collect()
}

/// Startup refusal. A retired signing variable is never ignored: Core refuses to start while one is configured.
pub fn refuse_retired_signing_configuration(lookup: impl Fn(&str) -> Option<String>) -> Result<(), String> {
    let set = retired_signing_variables_set(lookup);
    if set.is_empty() {
        return Ok(());
    }
    Err(format!(
        "refusing to start: retired execution-authorization signing is configured ({}). Core signs hybrid authorizations with \
         AIGOV_AUTHORIZATION_SEED_FILE and a trust manifest (AIGOV_TRUST_MANIFEST_FILE). Remove the retired variables.",
        set.join(", ")
    ))
}

pub fn approval_refusal(
    events: &[crate::schema::EvidenceEvent],
    call: &crate::schema::EvidenceEvent,
) -> Option<&'static str> {
    let trust = crate::approval_evidence::ApprovalTrust::default();
    let ctx = crate::approval_evidence::ApprovalContext {
        tenant_id: "",
        now: chrono::Utc::now(),
        policy_digests: &[],
        trust: &trust,
        require_v2: false,
        max_lifetime_seconds: crate::approval_evidence::DEFAULT_MAX_LIFETIME_SECONDS,
    };
    crate::approval_evidence::refusal(events, call, &ctx)
}

/// The existing checks only: the approval exists, is not revoked, approves this call, and is unused.
/// Used by `crate::approval_evidence::refusal`, which adds the v2 binding checks.
pub fn approval_refusal_base(
    events: &[crate::schema::EvidenceEvent],
    call: &crate::schema::EvidenceEvent,
) -> Option<&'static str> {
    let text = |e: &crate::schema::EvidenceEvent, k: &str| -> String {
        e.payload
            .get(k)
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string()
    };
    let want = text(call, "approval_event_id");
    if want.is_empty() {
        return Some("approval_missing");
    }
    let Some(approval) = events
        .iter()
        .find(|e| e.event_type == "human_approved" && e.event_id == want)
    else {
        return Some("approval_not_found");
    };
    if events
        .iter()
        .any(|e| e.event_type == "human_approval_revoked" && text(e, "approval_event_id") == want)
    {
        return Some("approval_revoked");
    }
    if text(approval, "decision") != "approve" {
        return Some("approval_not_approved");
    }
    let call_tool_call_id = text(call, "tool_call_id");
    if call_tool_call_id.is_empty() || call_tool_call_id != text(approval, "tool_call_id") {
        return Some("approval_tool_call_mismatch");
    }
    // Only calls consume an approval. A revocation names the approval too, but it does not use it.
    if events.iter().any(|e| {
        e.event_id != call.event_id
            && e.event_type != "human_approval_revoked"
            && text(e, "approval_event_id") == want
    }) {
        return Some("approval_already_consumed");
    }
    None
}

#[cfg(test)]
mod approval_tests {
    use super::*;
    use crate::schema::EvidenceEvent;
    
    use serde_json::json;

    fn ev(id: &str, ty: &str, payload: Value) -> EvidenceEvent {
        EvidenceEvent {
            event_id: id.into(),
            event_type: ty.into(),
            ts_utc: "2026-11-26T10:00:00Z".into(),
            actor: "test".into(),
            system: "test".into(),
            run_id: "run-1".into(),
            environment: None,
            payload,
            parent_run_id: None,
            root_run_id: None,
            delegated_from_event_id: None,
            agent_id: None,
            agent_role: None,
            delegation_reason: None,
        }
    }

    fn approval(decision: &str, tool_call_id: &str) -> EvidenceEvent {
        ev(
            "appr-1",
            "human_approved",
            json!({"decision": decision, "tool_call_id": tool_call_id}),
        )
    }

    fn call(approval_id: &str, tool_call_id: &str) -> EvidenceEvent {
        ev(
            "call-1",
            "consequential_tool_call",
            json!({"tool_name": "create_file", "tool_call_id": tool_call_id, "approval_event_id": approval_id}),
        )
    }

    #[test]
    fn a_real_unused_approval_of_this_call_is_accepted() {
        assert_eq!(
            approval_refusal(&[approval("approve", "tc-1")], &call("appr-1", "tc-1")),
            None
        );
    }

    #[test]
    fn a_missing_or_blank_approval_id_is_refused() {
        assert_eq!(
            approval_refusal(&[], &call("", "tc-1")),
            Some("approval_missing")
        );
        assert_eq!(
            approval_refusal(&[], &call("   ", "tc-1")),
            Some("approval_missing")
        );
    }

    #[test]
    fn an_approval_that_does_not_exist_is_refused() {
        assert_eq!(
            approval_refusal(&[], &call("appr-1", "tc-1")),
            Some("approval_not_found")
        );
        // A different event with the same shape is not an approval.
        let other = ev(
            "appr-1",
            "tool_call",
            json!({"decision": "approve", "tool_call_id": "tc-1"}),
        );
        assert_eq!(
            approval_refusal(&[other], &call("appr-1", "tc-1")),
            Some("approval_not_found")
        );
    }

    #[test]
    fn a_rejection_is_not_an_approval() {
        assert_eq!(
            approval_refusal(&[approval("reject", "tc-1")], &call("appr-1", "tc-1")),
            Some("approval_not_approved")
        );
    }

    #[test]
    fn an_approval_for_another_tool_call_is_refused() {
        assert_eq!(
            approval_refusal(&[approval("approve", "tc-other")], &call("appr-1", "tc-1")),
            Some("approval_tool_call_mismatch")
        );
        assert_eq!(
            approval_refusal(&[approval("approve", "")], &call("appr-1", "")),
            Some("approval_tool_call_mismatch")
        );
    }

    #[test]
    fn a_revoked_approval_is_refused() {
        let revoked = ev(
            "rev-1",
            "human_approval_revoked",
            json!({"approval_event_id": "appr-1"}),
        );
        assert_eq!(
            approval_refusal(
                &[approval("approve", "tc-1"), revoked],
                &call("appr-1", "tc-1")
            ),
            Some("approval_revoked")
        );
    }

    #[test]
    fn an_approval_already_used_by_another_call_is_refused() {
        let earlier = ev(
            "call-0",
            "consequential_tool_call",
            json!({"approval_event_id": "appr-1", "tool_call_id": "tc-1"}),
        );
        assert_eq!(
            approval_refusal(
                &[approval("approve", "tc-1"), earlier],
                &call("appr-1", "tc-1")
            ),
            Some("approval_already_consumed")
        );
    }
}

#[cfg(test)]
mod retired_signing_refusal {
    use super::*;
    use std::collections::HashMap;

    fn env(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn no_retired_variable_is_accepted() {
        let none = env(&[("AIGOV_AUTHORIZATION_SEED_FILE", "/x")]);
        assert!(refuse_retired_signing_configuration(|k| none.get(k).cloned()).is_ok());
    }

    #[test]
    fn each_retired_variable_refuses_startup_and_is_named() {
        for var in RETIRED_SIGNING_ENV {
            let set = env(&[(var, "1")]);
            let err = refuse_retired_signing_configuration(|k| set.get(k).cloned()).unwrap_err();
            assert!(err.contains("retired execution-authorization signing"), "{err}");
            assert!(err.contains(var), "{err}");
        }
    }

    #[test]
    fn an_empty_or_blank_retired_variable_is_not_configuration() {
        let blank = env(&[("AIGOV_EXECUTION_AUTH_SIGNING_SEED_HEX", "   "), ("AIGOV_KEY_REGISTRY_PATH", "")]);
        assert!(refuse_retired_signing_configuration(|k| blank.get(k).cloned()).is_ok());
    }

    #[test]
    fn every_retired_variable_is_listed_once() {
        let mut seen = std::collections::HashSet::new();
        for var in RETIRED_SIGNING_ENV {
            assert!(seen.insert(*var), "{var} listed twice");
        }
        assert_eq!(seen.len(), 7);
    }
}
