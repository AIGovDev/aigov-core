//! Internal read-only governance mode integration. No execution authorization.
use crate::governance_mode::{decide, GovernanceMode, GovernanceVerdict};
use serde_json::{json, Value};

pub fn preview(
    run_id: &str,
    base: &str,
    base_reasons: &[String],
    mode: GovernanceMode,
    authenticated_tenant: &str,
    allowlist: &str,
) -> Value {
    let base = match base {
        "VALID" => GovernanceVerdict::Valid,
        "INVALID" => GovernanceVerdict::Invalid,
        _ => GovernanceVerdict::Blocked,
    };
    let allowed = !authenticated_tenant.is_empty()
        && allowlist
            .split(',')
            .map(str::trim)
            .any(|t| t == authenticated_tenant);
    // No trusted overlay producer exists yet. Never accept one from the caller.
    let decision = decide(mode, allowed, base, None);
    let verdict = |v| match v {
        GovernanceVerdict::Valid => "VALID",
        GovernanceVerdict::Invalid => "INVALID",
        GovernanceVerdict::Blocked => "BLOCKED",
    };
    let mode_label = match mode {
        GovernanceMode::Off => "off",
        GovernanceMode::Shadow => "shadow",
        GovernanceMode::Enforced => "enforced",
    };
    json!({
        "schema_version": "aigov.governance_preview.v1",
        "run_id": run_id,
        "preview": true,
        "authorizes_execution": false,
        "base_verdict": verdict(base),
        "base_reason_codes": base_reasons,
        "verdict": verdict(decision.verdict),
        "configured_mode": mode_label,
        "effective_mode": if decision.enforcement_deferred { "shadow" } else { mode_label },
        "overlay_available": false,
        "overlay_reported": decision.overlay_reported,
        "enforcement_deferred": decision.enforcement_deferred,
        "reason_codes": decision.reasons,
        "warnings": decision.warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn allowlisted_enforcement_blocks_when_overlay_is_missing() {
        let v = preview("r", "VALID", &[], GovernanceMode::Enforced, "a", " b, a ");
        assert_eq!(v["verdict"], "BLOCKED");
        assert_eq!(v["reason_codes"][0], "governance_overlay_missing");
        assert_eq!(v["authorizes_execution"], false);
    }
    #[test]
    fn exact_tenant_matching_and_rollback() {
        let v = preview("r", "VALID", &[], GovernanceMode::Enforced, "ab", "a,b");
        assert_eq!(v["effective_mode"], "shadow");
        assert_eq!(v["verdict"], "VALID");
        for mode in [GovernanceMode::Off, GovernanceMode::Shadow] {
            let v = preview("r", "VALID", &[], mode, "a", "a");
            assert_eq!(v["verdict"], "VALID");
            assert_eq!(v["authorizes_execution"], false);
        }
    }
    #[test]
    fn cannot_promote_invalid_blocked_or_unknown() {
        for base in ["INVALID", "BLOCKED", "UNKNOWN"] {
            for mode in [
                GovernanceMode::Off,
                GovernanceMode::Shadow,
                GovernanceMode::Enforced,
            ] {
                let v = preview("r", base, &[], mode, "a", "a");
                assert_ne!(v["verdict"], "VALID");
            }
        }
    }
}
