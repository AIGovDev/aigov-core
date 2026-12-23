//! Cross-language contract: the exact bytes an approver signs (approval v2 binding), as produced by the
//! Rust canonical implementation. contracts/approval-evidence/binding_vectors.json is read by the Python
//! tests in Compliance Engine. Set AIGOV_WRITE_APPROVAL_VECTORS=1 to regenerate the file.

use aigov_audit::approval_evidence::{binding_message, APPROVAL_SCHEMA_V2};
use aigov_audit::schema::EvidenceEvent;
use serde_json::{json, Value};
use std::path::PathBuf;

fn fields(overrides: &[(&str, &str)]) -> Value {
    let mut p = json!({
        "approval_schema": APPROVAL_SCHEMA_V2,
        "decision": "approve",
        "tenant_id": "tenant-a",
        "subject_id": "subject-1",
        "approver_id": "alice",
        "action_id": "send_payment",
        "arguments_digest": "argsdigest-0001",
        "policy_id": "policy-1",
        "policy_revision_digest": "rev-digest-0001",
        "scope": "tool:send_payment",
        "issued_at_utc": "2026-12-01T10:00:00Z",
        "expires_at_utc": "2026-12-01T10:05:00Z",
        "nonce": "nonce-0001",
        "signing_kid": "kid-0001",
        "signature": "ignored-by-binding",
    });
    for (k, v) in overrides {
        p[*k] = json!(*v);
    }
    p
}

fn event(id: &str, run: &str, payload: Value) -> EvidenceEvent {
    EvidenceEvent {
        event_id: id.into(),
        event_type: "human_approved".into(),
        ts_utc: "2026-12-01T10:00:00Z".into(),
        actor: "x".into(),
        system: "x".into(),
        run_id: run.into(),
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

fn cases() -> Vec<(&'static str, EvidenceEvent)> {
    vec![
        ("basic", event("ap-1", "run-1", fields(&[]))),
        (
            "unicode_subject",
            event("ap-2", "run-1", fields(&[("subject_id", "zákazník-😀")])),
        ),
        (
            "quote_and_slash",
            event("ap-3", "run-1", fields(&[("nonce", "a\"b/c\\d")])),
        ),
        (
            "control_char",
            event("ap-4", "run-1", fields(&[("nonce", "a\u{1f}b")])),
        ),
        (
            "empty_subject_allowed",
            event("ap-5", "run-1", fields(&[("subject_id", "")])),
        ),
    ]
}

#[test]
fn binding_bytes_match_the_contract_file() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../contracts/approval-evidence/binding_vectors.json");
    let computed: Vec<Value> = cases()
        .into_iter()
        .map(|(name, ev)| {
            let msg = binding_message(&ev).expect("binding");
            json!({ "name": name, "event_id": ev.event_id, "run_id": ev.run_id, "payload": ev.payload,
                    "message_hex": hex::encode(&msg) })
        })
        .collect();
    let doc = json!({ "contract": "aigov.human_approval.v2.binding", "vectors": computed });
    if std::env::var("AIGOV_WRITE_APPROVAL_VECTORS").as_deref() == Ok("1") {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, serde_json::to_string_pretty(&doc).unwrap() + "\n").unwrap();
    }
    let expected: Value =
        serde_json::from_str(&std::fs::read_to_string(&path).expect("contract file")).unwrap();
    assert_eq!(
        expected, doc,
        "binding bytes changed: regenerate deliberately and update Compliance Engine"
    );
}
