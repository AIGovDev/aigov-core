use crate::policy::PolicyViolation;
use crate::schema::EvidenceEvent;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnknownEventTypeBehavior {
    Allow,
    Reject,
}

impl std::str::FromStr for UnknownEventTypeBehavior {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "allow" => Ok(Self::Allow),
            "reject" => Ok(Self::Reject),
            _ => Err(()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldType {
    String,
    Number,
    Boolean,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PayloadSchema {
    /// Fields required to be present and of the declared type.
    pub required: BTreeMap<String, FieldType>,
    /// Fields required to be present and non-empty strings (stronger than `FieldType::String`).
    #[serde(default)]
    pub required_nonempty_strings: BTreeSet<String>,
}

impl PayloadSchema {
    pub fn validate(&self, payload: &serde_json::Value) -> Result<(), PolicyViolation> {
        let obj = payload.as_object().ok_or_else(|| PolicyViolation {
            code: "schema_invalid".to_string(),
            message: "policy_violation: payload must be a JSON object".to_string(),
        })?;

        for (k, t) in self.required.iter() {
            let Some(v) = obj.get(k) else {
                return Err(PolicyViolation {
                    code: "schema_invalid".to_string(),
                    message: format!("policy_violation: payload missing required field {k}"),
                });
            };
            let ok = match t {
                FieldType::String => v.as_str().is_some(),
                FieldType::Number => v.as_f64().is_some(),
                FieldType::Boolean => v.as_bool().is_some(),
            };
            if !ok {
                return Err(PolicyViolation {
                    code: "schema_invalid".to_string(),
                    message: format!("policy_violation: payload field {k} has wrong type"),
                });
            }
        }

        for k in self.required_nonempty_strings.iter() {
            let Some(v) = obj.get(k) else {
                return Err(PolicyViolation {
                    code: "schema_invalid".to_string(),
                    message: format!("policy_violation: payload missing required field {k}"),
                });
            };
            let ok = v.as_str().map(|s| !s.trim().is_empty()).unwrap_or(false);
            if !ok {
                return Err(PolicyViolation {
                    code: "schema_invalid".to_string(),
                    message: format!(
                        "policy_violation: payload field {k} must be a non-empty string"
                    ),
                });
            }
        }

        Ok(())
    }
}

/// Cross-event deterministic gate types (Phase 1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Gate {
    /// Require that a prior event type exists for the same run_id.
    RequiresEventType {
        event_type: String,
        code: String,
        message: String,
    },

    /// Require a prior `evaluation_reported` with `passed=true` for the same run_id.
    RequiresPassedEvaluation { code: String, message: String },

    /// Require a prior `risk_reviewed` with decision=approve and matching linkage keys.
    RequiresRiskReviewedApproved {
        code: String,
        message: String,
        linkage_keys: Vec<String>,
    },

    /// Require a prior `human_approved` with decision=approve and matching linkage keys,
    /// and that its `event_id` matches payload field `approved_human_event_id`.
    RequiresHumanApprovedForPromotion {
        code: String,
        message: String,
        linkage_keys: Vec<String>,
        approved_event_id_field: String,
    },

    /// Require payload field `scope` equals a constant.
    RequiresScope {
        scope: String,
        code: String,
        message: String,
    },

    /// Require that payload field `decision` is one of the allowed values.
    RequiresDecisionEnum {
        field: String,
        allowed: Vec<String>,
        code: String,
        message: String,
    },

    /// Require that payload field `approver` is in a configured allowlist (case-insensitive).
    RequiresApproverAllowlist {
        field: String,
        allowlist: Vec<String>,
        code: String,
        message_prefix: String,
    },

    /// Require that the event's `ts_utc` is within `max_skew_seconds` of the server's clock at ingest.
    /// Used on approval events, so an approval cannot be backdated to look fresh later.
    RequiresTimestampNearServerTime {
        max_skew_seconds: i64,
        code: String,
        message: String,
    },

    /// Require an unconsumed, in-date approval for this event. The payload field `approval_field` holds the
    /// approval's `event_id`. The approval must be a `human_approved` event in the same run, with decision
    /// `approve`, the given `scope`, matching `linkage_keys`, and an age (server clock minus its `ts_utc`) of
    /// at most `max_age_seconds`. No other event in the run may already reference the same approval.
    /// Evaluated under the ledger lock, so two concurrent events cannot both consume one approval.
    RequiresUnconsumedApproval {
        approval_field: String,
        scope: String,
        max_age_seconds: i64,
        linkage_keys: Vec<String>,
        code: String,
        message: String,
    },

    /// Require two payload fields to hold the same non-empty string. Used to check that an approver
    /// named in the payload is the authenticated identity of the request.
    RequiresFieldMatchesField {
        field: String,
        other_field: String,
        code: String,
        message: String,
    },

    /// Require a relation between this event's authenticated principal and the authenticated principal of the
    /// event named by `reference_field` (an `event_id` in the same run). `same` forbids self-approval for
    /// revocation (the approver who revokes must be the one who approved). `distinct` forbids an approver from
    /// approving their own request.
    RequiresPrincipalRelation {
        reference_field: String,
        relation: PrincipalRelation,
        code: String,
        message: String,
    },

    /// Require that the authorization named in `authorization_field` was issued for a consequential call in this
    /// run, with the same tool and argument digest, and that no execution receipt already exists for it.
    RequiresIssuedAuthorization {
        authorization_field: String,
        code: String,
        message: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalRelation {
    Same,
    Distinct,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventTypeRule {
    pub payload_schema: PayloadSchema,
    #[serde(default)]
    pub gates: Vec<Gate>,
}

#[derive(Debug, Clone)]
pub struct RuntimePolicy {
    pub policy_id: String,
    pub version: String,
    pub unknown_event_types: UnknownEventTypeBehavior,
    pub event_rules: BTreeMap<String, EventTypeRule>,
}

impl RuntimePolicy {
    pub fn digest_sha256(&self) -> String {
        // Deterministic digest over canonical JSON representation of this runtime policy.
        // Note: this is an internal digest (used for drift detection and exports). Signed-policy
        // payload digests will be defined in the signed policy module.
        let v = serde_json::json!({
            "schema": "aigov.runtime_policy_digest.v1",
            "policy_id": self.policy_id,
            "version": self.version,
            "unknown_event_types": match self.unknown_event_types {
                UnknownEventTypeBehavior::Allow => "allow",
                UnknownEventTypeBehavior::Reject => "reject",
            },
            "event_rules": self.event_rules
        });
        let bytes = serde_json::to_vec(&v).expect("runtime policy serde");
        let mut h = Sha256::new();
        h.update(bytes);
        hex::encode(h.finalize())
    }
}

pub trait LedgerView {
    fn iter_events_for_run<'a>(
        &'a self,
        run_id: &'a str,
    ) -> Box<dyn Iterator<Item = EvidenceEvent> + 'a>;
}

/// Evaluate ingest-time policy (schema + cross-event gates).
pub fn enforce_ingest(
    policy: &RuntimePolicy,
    event: &EvidenceEvent,
    ledger: &dyn LedgerView,
) -> Result<(), PolicyViolation> {
    enforce_ingest_at(policy, event, ledger, chrono::Utc::now())
}

/// As `enforce_ingest`, with the server time supplied by the caller (used by tests and by the locked append).
pub fn enforce_ingest_at(
    policy: &RuntimePolicy,
    event: &EvidenceEvent,
    ledger: &dyn LedgerView,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<(), PolicyViolation> {
    // A tool-call approval carries approval-evidence v2. Its own contract applies (approval_evidence::check_at_ingest),
    // not the model-lifecycle payload schema of the active policy. The binding to a specific call is checked when the
    // call is made, under the ledger lock (approval_evidence::refusal).
    if event.event_type == "human_approved" && event.payload.get("approval_schema").is_some() {
        let trust = crate::approval_evidence::trust_from_env().map_err(|e| PolicyViolation {
            code: "approval_trust_invalid".to_string(),
            message: format!("policy_violation: approval trust configuration invalid: {e}"),
        })?;
        return crate::approval_evidence::check_at_ingest(
            event,
            now,
            trust,
            crate::approval_evidence::max_lifetime_from_env(),
        )
        .map_err(|reason| {
            with_reason_code(PolicyViolation {
                code: reason.to_string(),
                message: "policy_violation: human approval refused".to_string(),
            })
        });
    }

    let Some(rule) = policy.event_rules.get(event.event_type.as_str()) else {
        return match policy.unknown_event_types {
            UnknownEventTypeBehavior::Allow => Ok(()),
            UnknownEventTypeBehavior::Reject => Err(PolicyViolation {
                code: "unknown_event_type".to_string(),
                message: format!(
                    "policy_violation: unknown event_type={}; refusing by policy",
                    event.event_type
                ),
            }),
        };
    };

    rule.payload_schema.validate(&event.payload)?;

    for gate in rule.gates.iter() {
        enforce_gate(gate, event, ledger, now).map_err(with_reason_code)?;
    }

    Ok(())
}

/// Append the gate code as a machine-readable `reason=<code>` token, unless the message already has one.
/// Clients use this token to tell refusals apart without parsing the prose.
fn with_reason_code(v: PolicyViolation) -> PolicyViolation {
    if v.message.contains("reason=") {
        return v;
    }
    PolicyViolation {
        message: format!("{} reason={}", v.message, v.code),
        code: v.code,
    }
}

fn enforce_gate(
    gate: &Gate,
    event: &EvidenceEvent,
    ledger: &dyn LedgerView,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<(), PolicyViolation> {
    match gate {
        Gate::RequiresEventType {
            event_type,
            code,
            message,
        } => {
            let ok = ledger
                .iter_events_for_run(&event.run_id)
                .any(|e| e.event_type == *event_type);
            if ok {
                Ok(())
            } else {
                Err(PolicyViolation {
                    code: code.clone(),
                    message: message.clone(),
                })
            }
        }
        Gate::RequiresPassedEvaluation { code, message } => {
            let ok = ledger.iter_events_for_run(&event.run_id).any(|e| {
                if e.event_type != "evaluation_reported" {
                    return false;
                }
                e.payload
                    .get("passed")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
            });
            if ok {
                Ok(())
            } else {
                Err(PolicyViolation {
                    code: code.clone(),
                    message: message.clone(),
                })
            }
        }
        Gate::RequiresRiskReviewedApproved {
            code,
            message,
            linkage_keys,
        } => {
            let ok = ledger.iter_events_for_run(&event.run_id).any(|e| {
                if e.event_type != "risk_reviewed" {
                    return false;
                }
                let decision = e
                    .payload
                    .get("decision")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if decision != "approve" {
                    return false;
                }
                linkage_keys.iter().all(|k| {
                    let a = event.payload.get(k).and_then(|v| v.as_str()).unwrap_or("");
                    let b = e.payload.get(k).and_then(|v| v.as_str()).unwrap_or("");
                    !a.trim().is_empty() && a == b
                })
            });
            if ok {
                Ok(())
            } else {
                Err(PolicyViolation {
                    code: code.clone(),
                    message: message.clone(),
                })
            }
        }
        Gate::RequiresTimestampNearServerTime {
            max_skew_seconds,
            code,
            message,
        } => {
            let fail = || PolicyViolation {
                code: code.clone(),
                message: message.clone(),
            };
            let ts = chrono::DateTime::parse_from_rfc3339(&event.ts_utc)
                .map_err(|_| fail())?
                .with_timezone(&chrono::Utc);
            let skew = (ts - now).num_seconds().abs();
            if skew <= *max_skew_seconds {
                Ok(())
            } else {
                Err(fail())
            }
        }
        Gate::RequiresUnconsumedApproval {
            approval_field,
            scope,
            max_age_seconds,
            linkage_keys,
            code,
            message,
        } => {
            let fail = |reason: &str| PolicyViolation {
                code: code.clone(),
                message: format!("{message} reason={reason}"),
            };
            let want = event
                .payload
                .get(approval_field)
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            if want.is_empty() {
                return Err(fail("approval_missing"));
            }
            let events: Vec<EvidenceEvent> = ledger.iter_events_for_run(&event.run_id).collect();
            // Only calls consume an approval. A revocation names the approval too, but it does not use it.
            let consumed = events.iter().any(|e| {
                e.event_id != event.event_id
                    && e.event_type != "human_approval_revoked"
                    && e.payload.get(approval_field).and_then(|v| v.as_str()) == Some(want.as_str())
            });
            if consumed {
                return Err(fail("approval_already_consumed"));
            }
            let revoked = events.iter().any(|e| {
                e.event_type == "human_approval_revoked"
                    && e.payload.get("approval_event_id").and_then(|v| v.as_str())
                        == Some(want.as_str())
            });
            if revoked {
                return Err(fail("approval_revoked"));
            }
            let Some(approval) = events
                .iter()
                .find(|e| e.event_type == "human_approved" && e.event_id == want)
            else {
                return Err(fail("approval_not_found"));
            };
            let field = |k: &str| {
                approval
                    .payload
                    .get(k)
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
            };
            if field("decision") != "approve" {
                return Err(fail("approval_not_approved"));
            }
            if field("scope") != scope {
                return Err(fail("approval_scope_mismatch"));
            }
            for k in linkage_keys.iter() {
                let a = event.payload.get(k).and_then(|v| v.as_str()).unwrap_or("");
                let b = approval
                    .payload
                    .get(k)
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if a.trim().is_empty() || a != b {
                    return Err(fail("approval_linkage_mismatch"));
                }
            }
            let granted = chrono::DateTime::parse_from_rfc3339(&approval.ts_utc)
                .map_err(|_| fail("approval_timestamp_invalid"))?
                .with_timezone(&chrono::Utc);
            let age = (now - granted).num_seconds();
            if age < -5 {
                return Err(fail("approval_in_future"));
            }
            if age > *max_age_seconds {
                return Err(fail("approval_expired"));
            }
            Ok(())
        }
        Gate::RequiresFieldMatchesField {
            field,
            other_field,
            code,
            message,
        } => {
            let a = event
                .payload
                .get(field)
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let b = event
                .payload
                .get(other_field)
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if !a.is_empty() && a == b {
                Ok(())
            } else {
                Err(PolicyViolation {
                    code: code.clone(),
                    message: message.clone(),
                })
            }
        }
        Gate::RequiresPrincipalRelation {
            reference_field,
            relation,
            code,
            message,
        } => {
            let fail = || PolicyViolation {
                code: code.clone(),
                message: message.clone(),
            };
            let reference = event
                .payload
                .get(reference_field)
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            if reference.is_empty() {
                return Err(fail());
            }
            let referenced = ledger
                .iter_events_for_run(&event.run_id)
                .find(|e| e.event_id == reference)
                .ok_or_else(fail)?;
            let mine = event
                .payload
                .get("authenticated_principal")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let theirs = referenced
                .payload
                .get("authenticated_principal")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if mine.is_empty() || theirs.is_empty() {
                return Err(fail());
            }
            let ok = match relation {
                PrincipalRelation::Same => mine == theirs,
                PrincipalRelation::Distinct => mine != theirs,
            };
            if ok {
                Ok(())
            } else {
                Err(fail())
            }
        }
        Gate::RequiresIssuedAuthorization {
            authorization_field,
            code,
            message,
        } => {
            let fail = || PolicyViolation {
                code: code.clone(),
                message: message.clone(),
            };
            let auth_id = event
                .payload
                .get(authorization_field)
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            if auth_id.is_empty() {
                return Err(fail());
            }
            let events: Vec<EvidenceEvent> = ledger.iter_events_for_run(&event.run_id).collect();
            let issued = events.iter().find(|e| {
                (e.event_type == "consequential_tool_call" || e.event_type == "tool_call")
                    && e.payload
                        .get("execution_authorization_id")
                        .and_then(|v| v.as_str())
                        == Some(auth_id.as_str())
            });
            let Some(issued) = issued else {
                return Err(fail());
            };
            let same_call = issued.payload.get("tool_name") == event.payload.get("tool_name")
                && issued.payload.get("args_binding_hash")
                    == event.payload.get("args_binding_hash");
            if !same_call {
                return Err(fail());
            }
            let receipted = events.iter().any(|e| {
                e.event_type == "execution_receipt"
                    && e.event_id != event.event_id
                    && e.payload.get(authorization_field).and_then(|v| v.as_str())
                        == Some(auth_id.as_str())
            });
            if receipted {
                return Err(fail());
            }
            Ok(())
        }
        Gate::RequiresHumanApprovedForPromotion {
            code,
            message,
            linkage_keys,
            approved_event_id_field,
        } => {
            let want = event
                .payload
                .get(approved_event_id_field)
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            if want.is_empty() {
                return Err(PolicyViolation {
                    code: code.clone(),
                    message: message.clone(),
                });
            }

            let ok = ledger.iter_events_for_run(&event.run_id).any(|e| {
                if e.event_type != "human_approved" || e.event_id != want {
                    return false;
                }
                let scope_ok = e
                    .payload
                    .get("scope")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    == "model_promoted";
                let decision_ok = e
                    .payload
                    .get("decision")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    == "approve";
                if !(scope_ok && decision_ok) {
                    return false;
                }
                linkage_keys.iter().all(|k| {
                    let a = event.payload.get(k).and_then(|v| v.as_str()).unwrap_or("");
                    let b = e.payload.get(k).and_then(|v| v.as_str()).unwrap_or("");
                    !a.trim().is_empty() && a == b
                })
            });
            if ok {
                Ok(())
            } else {
                Err(PolicyViolation {
                    code: code.clone(),
                    message: message.clone(),
                })
            }
        }
        Gate::RequiresScope {
            scope,
            code,
            message,
        } => {
            let got = event
                .payload
                .get("scope")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if got == scope {
                Ok(())
            } else {
                Err(PolicyViolation {
                    code: code.clone(),
                    message: message.clone(),
                })
            }
        }
        Gate::RequiresDecisionEnum {
            field,
            allowed,
            code,
            message,
        } => {
            let got = event.payload.get(field).and_then(|v| v.as_str());
            let ok = got.is_some_and(|s| allowed.iter().any(|a| a == s));
            if ok {
                Ok(())
            } else {
                Err(PolicyViolation {
                    code: code.clone(),
                    message: message.clone(),
                })
            }
        }
        Gate::RequiresApproverAllowlist {
            field,
            allowlist,
            code,
            message_prefix,
        } => {
            let got = event
                .payload
                .get(field)
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if got.is_empty() {
                return Err(PolicyViolation {
                    code: "schema_invalid".to_string(),
                    message: format!("policy_violation: {field} must be a non-empty string"),
                });
            }
            let ok = allowlist.iter().any(|a| a == &got);
            if ok {
                Ok(())
            } else {
                Err(PolicyViolation {
                    code: code.clone(),
                    message: format!("{message_prefix} '{got}'"),
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::UnknownEventTypeBehavior;
    use std::str::FromStr;

    #[test]
    fn unknown_event_type_behavior_from_str() {
        assert_eq!(
            UnknownEventTypeBehavior::from_str("allow").unwrap(),
            UnknownEventTypeBehavior::Allow
        );
        assert_eq!(
            UnknownEventTypeBehavior::from_str("REJECT").unwrap(),
            UnknownEventTypeBehavior::Reject
        );
        assert!(UnknownEventTypeBehavior::from_str("nope").is_err());
    }
}
