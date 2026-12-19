//! Runtime governance enforcement contract (`AIGOV_RUNTIME_GOVERNANCE_ENFORCEMENT`), as specified in
//! `docs/governance/runtime_enforcement_gate.md`.
//!
//! This module holds the decision rules only: how a mode and a tenant allowlist entry change a base verdict, given the
//! governance overlay that was computed for the request. It does not evaluate the overlay. The internal read-only governance preview calls it. The
//! preview endpoint and the overlay producers are not implemented (see the spec's status note and the PR that adds this module).
//!
//! Rules (from the spec):
//! - `off` (default, and any missing or unknown value): the overlay is not computed or reported and the verdict is unchanged.
//! - `shadow`: the overlay is reported; the verdict is unchanged.
//! - `enforced` for an allowlisted tenant: a blocking overlay can only lower the verdict to `Blocked`. If the overlay cannot be
//!   evaluated, the result is `Blocked` (fail closed). A non-allowlisted tenant behaves as `shadow`.
//! - No mode ever turns `Invalid` or `Blocked` into `Valid`, and no overlay grants validity.

/// The three documented modes. Anything other than `shadow` or `enforced` is `Off`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GovernanceMode {
    Off,
    Shadow,
    Enforced,
}

pub fn parse_mode(raw: &str) -> GovernanceMode {
    match raw.trim().to_ascii_lowercase().as_str() {
        "shadow" => GovernanceMode::Shadow,
        "enforced" => GovernanceMode::Enforced,
        _ => GovernanceMode::Off,
    }
}

/// A verdict of the preview surface. Ordered by severity: `Valid` < `Invalid` < `Blocked`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum GovernanceVerdict {
    Valid,
    Invalid,
    Blocked,
}

/// Result of evaluating the governance overlay for one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OverlayOutcome {
    /// The overlay was computed and found no blocking failure. Warnings may still be present.
    Pass { warnings: Vec<String> },
    /// The overlay was computed and has at least one blocking failure.
    Fail {
        reasons: Vec<String>,
        warnings: Vec<String>,
    },
    /// The overlay could not be evaluated (missing inputs, unreadable lineage, unknown reason codes that cannot be mapped).
    Unevaluable { reason: String },
}

/// What the caller reports about the overlay. `overlay` is `None` when the overlay was not computed (mode `off`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GovernanceDecision {
    pub mode: GovernanceMode,
    pub verdict: GovernanceVerdict,
    /// True when the overlay was computed for this request (modes `shadow` and `enforced`).
    pub overlay_reported: bool,
    /// True when `enforced` was requested but the tenant is not allowlisted; the request was treated as `shadow`.
    pub enforcement_deferred: bool,
    pub warnings: Vec<String>,
    pub reasons: Vec<String>,
}

/// Apply the contract to a base verdict.
///
/// `tenant_allowlisted` must come from the operator's allowlist (`AIGOV_RUNTIME_GOVERNANCE_ENFORCEMENT_TENANTS`), matched
/// against the ledger tenant that the gate resolved from the API key. Client headers are not an input.
pub fn decide(
    mode: GovernanceMode,
    tenant_allowlisted: bool,
    base: GovernanceVerdict,
    overlay: Option<&OverlayOutcome>,
) -> GovernanceDecision {
    match mode {
        GovernanceMode::Off => GovernanceDecision {
            mode,
            verdict: base,
            overlay_reported: false,
            enforcement_deferred: false,
            warnings: Vec::new(),
            reasons: Vec::new(),
        },
        GovernanceMode::Shadow => shadow(mode, base, overlay, false),
        GovernanceMode::Enforced if !tenant_allowlisted => shadow(mode, base, overlay, true),
        GovernanceMode::Enforced => {
            let (verdict, warnings, reasons) = match overlay {
                None => (
                    GovernanceVerdict::Blocked,
                    Vec::new(),
                    vec!["governance_overlay_missing".to_string()],
                ),
                Some(OverlayOutcome::Unevaluable { reason }) => (
                    GovernanceVerdict::Blocked,
                    Vec::new(),
                    vec![format!("governance_unevaluable: {reason}")],
                ),
                Some(OverlayOutcome::Fail { reasons, warnings }) => (
                    GovernanceVerdict::Blocked,
                    warnings.clone(),
                    reasons.clone(),
                ),
                Some(OverlayOutcome::Pass { warnings }) => {
                    (GovernanceVerdict::Valid, warnings.clone(), Vec::new())
                }
            };
            GovernanceDecision {
                mode,
                verdict: base.max(verdict),
                overlay_reported: true,
                enforcement_deferred: false,
                warnings,
                reasons,
            }
        }
    }
}

fn shadow(
    mode: GovernanceMode,
    base: GovernanceVerdict,
    overlay: Option<&OverlayOutcome>,
    deferred: bool,
) -> GovernanceDecision {
    let (warnings, reasons) = match overlay {
        None => (Vec::new(), vec!["governance_overlay_missing".to_string()]),
        Some(OverlayOutcome::Unevaluable { reason }) => (
            Vec::new(),
            vec![format!("governance_unevaluable: {reason}")],
        ),
        Some(OverlayOutcome::Fail { reasons, warnings }) => (warnings.clone(), reasons.clone()),
        Some(OverlayOutcome::Pass { warnings }) => (warnings.clone(), Vec::new()),
    };
    GovernanceDecision {
        mode,
        verdict: base,
        overlay_reported: true,
        enforcement_deferred: deferred,
        warnings,
        reasons,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use GovernanceVerdict::{Blocked, Invalid, Valid};

    fn pass() -> OverlayOutcome {
        OverlayOutcome::Pass {
            warnings: vec!["w".into()],
        }
    }
    fn fail() -> OverlayOutcome {
        OverlayOutcome::Fail {
            reasons: vec!["lineage_missing".into()],
            warnings: vec![],
        }
    }
    fn unevaluable() -> OverlayOutcome {
        OverlayOutcome::Unevaluable {
            reason: "lineage unreadable".into(),
        }
    }

    #[test]
    fn unknown_or_empty_values_are_off() {
        assert_eq!(parse_mode(""), GovernanceMode::Off);
        assert_eq!(parse_mode("none"), GovernanceMode::Off);
        assert_eq!(parse_mode("ENFORCED "), GovernanceMode::Enforced);
        assert_eq!(parse_mode(" shadow"), GovernanceMode::Shadow);
    }

    #[test]
    fn off_leaves_verdict_and_reports_no_overlay_even_when_given_one() {
        for base in [Valid, Invalid, Blocked] {
            let d = decide(GovernanceMode::Off, true, base, Some(&fail()));
            assert_eq!(d.verdict, base);
            assert!(!d.overlay_reported);
            assert!(d.reasons.is_empty() && d.warnings.is_empty());
        }
    }

    #[test]
    fn shadow_reports_the_overlay_and_never_changes_the_verdict() {
        for base in [Valid, Invalid, Blocked] {
            for overlay in [pass(), fail(), unevaluable()] {
                let d = decide(GovernanceMode::Shadow, true, base, Some(&overlay));
                assert_eq!(d.verdict, base, "shadow must not change {base:?}");
                assert!(d.overlay_reported);
                assert!(!d.enforcement_deferred);
            }
        }
        let d = decide(GovernanceMode::Shadow, false, Valid, Some(&fail()));
        assert_eq!(d.reasons, vec!["lineage_missing".to_string()]);
    }

    #[test]
    fn enforced_blocks_on_failure_for_an_allowlisted_tenant() {
        let d = decide(GovernanceMode::Enforced, true, Valid, Some(&fail()));
        assert_eq!(d.verdict, Blocked);
        assert!(d.overlay_reported && !d.enforcement_deferred);
        assert_eq!(d.reasons, vec!["lineage_missing".to_string()]);
    }

    #[test]
    fn enforced_passes_valid_through_when_the_overlay_passes() {
        let d = decide(GovernanceMode::Enforced, true, Valid, Some(&pass()));
        assert_eq!(d.verdict, Valid);
        assert_eq!(d.warnings, vec!["w".to_string()]);
    }

    #[test]
    fn enforced_fails_closed_when_the_overlay_cannot_be_evaluated() {
        let d = decide(GovernanceMode::Enforced, true, Valid, Some(&unevaluable()));
        assert_eq!(d.verdict, Blocked);
        assert!(d.reasons[0].starts_with("governance_unevaluable"));
        let missing = decide(GovernanceMode::Enforced, true, Valid, None);
        assert_eq!(missing.verdict, Blocked);
        assert_eq!(
            missing.reasons,
            vec!["governance_overlay_missing".to_string()]
        );
    }

    #[test]
    fn enforced_for_a_tenant_not_on_the_allowlist_behaves_as_shadow() {
        let d = decide(GovernanceMode::Enforced, false, Valid, Some(&fail()));
        assert_eq!(d.verdict, Valid);
        assert!(d.enforcement_deferred);
        assert!(d.overlay_reported);
        assert_eq!(d.reasons, vec!["lineage_missing".to_string()]);
    }

    #[test]
    fn no_mode_turns_invalid_or_blocked_into_valid() {
        let overlays = [Some(pass()), Some(fail()), Some(unevaluable()), None];
        for mode in [
            GovernanceMode::Off,
            GovernanceMode::Shadow,
            GovernanceMode::Enforced,
        ] {
            for allowlisted in [true, false] {
                for base in [Invalid, Blocked] {
                    for overlay in &overlays {
                        let d = decide(mode, allowlisted, base, overlay.as_ref());
                        assert!(
                            d.verdict >= base,
                            "{mode:?}/{allowlisted}: {base:?} became {:?}",
                            d.verdict
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn enforcement_never_lowers_a_base_verdict_for_any_overlay() {
        let overlays = [Some(pass()), Some(fail()), Some(unevaluable()), None];
        for allowlisted in [true, false] {
            for base in [Valid, Invalid, Blocked] {
                for overlay in &overlays {
                    let d = decide(
                        GovernanceMode::Enforced,
                        allowlisted,
                        base,
                        overlay.as_ref(),
                    );
                    assert!(d.verdict >= base);
                }
            }
        }
    }
}
