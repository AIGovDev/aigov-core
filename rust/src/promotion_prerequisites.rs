//! Core's authoritative prerequisites for a model promotion. They run inside the append transaction, after the head lock, over
//! the run's events as they are at that moment. The promotion is refused before anything is written when a prerequisite is not
//! met. The promotion is the only protected operation here: the hybrid authorization already binds the human approval to the
//! exact promotion arguments, and this module adds the evaluation and the risk review that the approval does not cover.
//!
//! Both prerequisites must match the promotion's own linkage (model version, dataset, system, assessment and risk). A
//! prerequisite for another model, dataset or assessment in the same run does not satisfy the promotion.

use crate::schema::EvidenceEvent;
use serde_json::Value;

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

/// The linkage a promotion must carry. Every field must be present and non-empty.
struct Linkage<'a> {
    ai_system_id: &'a str,
    dataset_id: &'a str,
    model_version_id: &'a str,
    assessment_id: &'a str,
    risk_id: &'a str,
    dataset_governance_commitment: &'a str,
}

fn linkage(payload: &Value) -> Result<Linkage<'_>, String> {
    let l = Linkage {
        ai_system_id: text(payload, "ai_system_id"),
        dataset_id: text(payload, "dataset_id"),
        model_version_id: text(payload, "model_version_id"),
        assessment_id: text(payload, "assessment_id"),
        risk_id: text(payload, "risk_id"),
        dataset_governance_commitment: text(payload, "dataset_governance_commitment"),
    };
    let missing = [
        l.ai_system_id,
        l.dataset_id,
        l.model_version_id,
        l.assessment_id,
        l.risk_id,
        l.dataset_governance_commitment,
    ]
    .iter()
    .any(|s| s.is_empty());
    if missing {
        return Err("policy_violation: model_promoted payload is missing its linkage fields".to_string());
    }
    Ok(l)
}

/// A passed evaluation for this exact model and dataset in this run.
fn evaluation_passed(events: &[EvidenceEvent], run_id: &str, l: &Linkage) -> bool {
    events.iter().any(|e| {
        e.run_id == run_id
            && e.event_type == "evaluation_reported"
            && e.payload.get("passed").and_then(Value::as_bool) == Some(true)
            && text(&e.payload, "model_version_id") == l.model_version_id
            && text(&e.payload, "dataset_id") == l.dataset_id
            && text(&e.payload, "ai_system_id") == l.ai_system_id
    })
}

/// An approving risk review linked to this exact assessment, risk, model, dataset, system and commitment.
fn risk_review_approved(events: &[EvidenceEvent], run_id: &str, l: &Linkage) -> bool {
    events.iter().any(|e| {
        e.run_id == run_id
            && e.event_type == "risk_reviewed"
            && text(&e.payload, "decision") == "approve"
            && text(&e.payload, "assessment_id") == l.assessment_id
            && text(&e.payload, "risk_id") == l.risk_id
            && text(&e.payload, "model_version_id") == l.model_version_id
            && text(&e.payload, "dataset_id") == l.dataset_id
            && text(&e.payload, "ai_system_id") == l.ai_system_id
            && text(&e.payload, "dataset_governance_commitment") == l.dataset_governance_commitment
    })
}

/// Checks the prerequisites of the event being appended. Other event types are not affected.
pub fn check(events: &[EvidenceEvent], event_type: &str, event_json: &str) -> Result<(), String> {
    if event_type != "model_promoted" {
        return Ok(());
    }
    let stamped: Value = serde_json::from_str(event_json).map_err(|e| format!("promotion event is not JSON: {e}"))?;
    let run_id = text(&stamped, "run_id");
    let payload = stamped.get("payload").ok_or("policy_violation: model_promoted has no payload")?;
    let l = linkage(payload)?;
    if !evaluation_passed(events, run_id, &l) {
        return Err("policy_violation: model_promoted requires a passed evaluation_reported for this model and dataset in this run".to_string());
    }
    if !risk_review_approved(events, run_id, &l) {
        return Err("policy_violation: model_promoted requires an approving risk_reviewed linked to this assessment, risk, model and dataset".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ev(event_type: &str, payload: Value) -> EvidenceEvent {
        serde_json::from_value(json!({
            "event_id": format!("e-{event_type}"), "event_type": event_type, "ts_utc": "2026-12-25T10:00:00Z",
            "actor": "a", "system": "s", "run_id": "run-1", "payload": payload,
        }))
        .unwrap()
    }

    fn promotion(mv: &str) -> String {
        json!({"event_id": "p-1", "event_type": "model_promoted", "run_id": "run-1", "payload": {
            "ai_system_id": "sys", "dataset_id": "ds", "model_version_id": mv, "assessment_id": "a1", "risk_id": "r1",
            "dataset_governance_commitment": "basic"}})
        .to_string()
    }

    fn evaluation(mv: &str, passed: bool) -> EvidenceEvent {
        ev("evaluation_reported", json!({"ai_system_id": "sys", "dataset_id": "ds", "model_version_id": mv, "passed": passed}))
    }

    fn review(decision: &str, assessment: &str) -> EvidenceEvent {
        ev("risk_reviewed", json!({"ai_system_id": "sys", "dataset_id": "ds", "model_version_id": "mv-1", "assessment_id": assessment,
            "risk_id": "r1", "dataset_governance_commitment": "basic", "decision": decision}))
    }

    #[test]
    fn satisfied_prerequisites_pass() {
        let events = vec![evaluation("mv-1", true), review("approve", "a1")];
        assert!(check(&events, "model_promoted", &promotion("mv-1")).is_ok());
    }

    #[test]
    fn a_missing_passed_evaluation_refuses() {
        let events = vec![evaluation("mv-1", false), review("approve", "a1")];
        let e = check(&events, "model_promoted", &promotion("mv-1")).unwrap_err();
        assert!(e.contains("passed evaluation_reported"), "{e}");
    }

    #[test]
    fn an_evaluation_for_another_model_does_not_satisfy_the_promotion() {
        let events = vec![evaluation("mv-OTHER", true), review("approve", "a1")];
        assert!(check(&events, "model_promoted", &promotion("mv-1")).is_err());
    }

    #[test]
    fn a_rejected_or_unlinked_risk_review_refuses() {
        assert!(check(&[evaluation("mv-1", true), review("reject", "a1")], "model_promoted", &promotion("mv-1")).is_err());
        assert!(check(&[evaluation("mv-1", true), review("approve", "a-OTHER")], "model_promoted", &promotion("mv-1")).is_err());
    }

    #[test]
    fn a_promotion_without_linkage_refuses() {
        let bare = json!({"event_type": "model_promoted", "run_id": "run-1", "payload": {"model_version_id": "mv-1"}}).to_string();
        assert!(check(&[evaluation("mv-1", true), review("approve", "a1")], "model_promoted", &bare).is_err());
    }

    #[test]
    fn other_event_types_are_not_affected() {
        assert!(check(&[], "evaluation_reported", "{}").is_ok());
    }
}
