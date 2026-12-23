//! Approval-evidence v2 through the real ledger file and the real locked append (`append_record_checked`).
//! The check closure is the production gate (`approval_evidence::refusal`), so concurrency, durability
//! and consumption are exercised exactly as in `aigov_api`.
//!
//! Not covered here: a separate operating-system process per consumer, and a crash mid-append. Those need
//! the long-running Core service and are tracked as the next milestone.

use std::sync::{Arc, Barrier};

use aigov_audit::approval_evidence::{
    binding_message, parse_trust, refusal, ApprovalContext, ApprovalTrust, APPROVAL_SCHEMA_V2,
};
use aigov_audit::audit_store::{
    append_record_atomic_with_run_count, append_record_checked, CheckedAppendError,
};
use aigov_audit::bundle::collect_events_for_run;
use aigov_audit::schema::EvidenceEvent;
use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};

const TENANT: &str = "tenant-a";
const POLICY: &str = "policy-1";
const DIGEST: &str = "d1d1d1";

fn event(id: &str, ty: &str, run: &str, payload: Value) -> EvidenceEvent {
    EvidenceEvent {
        event_id: id.into(),
        event_type: ty.into(),
        ts_utc: Utc::now().to_rfc3339(),
        actor: "test".into(),
        system: "test".into(),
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

fn signed_approval(sk: &SigningKey, issued: DateTime<Utc>, nonce: &str) -> EvidenceEvent {
    let kid = {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(sk.verifying_key().to_bytes()))
    };
    let mut ev = event(
        "ap-1",
        "human_approved",
        "run-1",
        json!({
            "approval_schema": APPROVAL_SCHEMA_V2,
            "decision": "approve",
            "tool_call_id": "tc-1",
            "tenant_id": TENANT,
            "subject_id": "subject-1",
            "approver_id": "alice",
            "action_id": "send_payment",
            "arguments_digest": "args-aaa",
            "policy_id": POLICY,
            "policy_revision_digest": DIGEST,
            "scope": "tool:send_payment",
            "issued_at_utc": issued.to_rfc3339(),
            "expires_at_utc": (issued + Duration::seconds(300)).to_rfc3339(),
            "nonce": nonce,
            "signing_kid": kid,
            "approval_id": "ap-1",
            "signature": "",
        }),
    );
    let msg = binding_message(&ev).unwrap();
    ev.payload["signature"] =
        json!(base64::engine::general_purpose::STANDARD.encode(sk.sign(&msg).to_bytes()));
    ev
}

fn trust(sk: &SigningKey) -> ApprovalTrust {
    let pk = base64::engine::general_purpose::STANDARD.encode(sk.verifying_key().to_bytes());
    parse_trust(
        &json!([{"issuer_id": "acme", "approvers": ["alice"], "pubkeys_base64": [pk]}]).to_string(),
    )
    .unwrap()
}

fn call(id: &str) -> EvidenceEvent {
    event(
        id,
        "consequential_tool_call",
        "run-1",
        json!({
            "tool_name": "send_payment",
            "tool_call_id": "tc-1",
            "args_binding_hash": "args-aaa",
            "approval_event_id": "ap-1",
            "subject_id": "subject-1",
        }),
    )
}

/// The production gate: read the run's history under the lock, then apply the v2 rules.
fn gate(
    for_call: EvidenceEvent,
    trust: ApprovalTrust,
    digests: Vec<(String, String)>,
) -> impl Fn(&str) -> Result<(), String> {
    move |p: &str| {
        let events = collect_events_for_run(p, &for_call.run_id)?;
        let ctx = ApprovalContext {
            tenant_id: TENANT,
            now: Utc::now(),
            policy_digests: &digests,
            trust: &trust,
            require_v2: true,
            max_lifetime_seconds: 300,
        };
        match refusal(&events, &for_call, &ctx) {
            None => Ok(()),
            Some(reason) => Err(format!(
                "policy_violation: a human approval is required reason={reason}"
            )),
        }
    }
}

fn digests() -> Vec<(String, String)> {
    vec![(POLICY.to_string(), DIGEST.to_string())]
}

#[test]
fn concurrent_v2_calls_consume_one_approval_exactly_once() {
    let sk = SigningKey::from_bytes(&[5u8; 32]);
    let dir = tempfile::tempdir().unwrap();
    let path = dir
        .path()
        .join("ledger.jsonl")
        .to_str()
        .unwrap()
        .to_string();
    append_record_atomic_with_run_count(&path, signed_approval(&sk, Utc::now(), "n-1"))
        .expect("approval append");

    let trust = Arc::new(trust(&sk));
    let digests = Arc::new(digests());
    let threads = 8;
    let barrier = Arc::new(Barrier::new(threads));
    let handles: Vec<_> = (0..threads)
        .map(|i| {
            let (path, trust, digests, barrier) = (
                path.clone(),
                trust.clone(),
                digests.clone(),
                barrier.clone(),
            );
            std::thread::spawn(move || {
                let ev = call(&format!("call-{i}"));
                barrier.wait();
                let check = gate(ev.clone(), (*trust).clone(), (*digests).clone());
                append_record_checked(&path, ev, &check)
            })
        })
        .collect();

    let (mut accepted, mut rejected) = (0, 0);
    for h in handles {
        match h.join().unwrap() {
            Ok(_) => accepted += 1,
            Err(CheckedAppendError::Rejected(msg)) => {
                assert!(msg.contains("approval_already_consumed"), "{msg}");
                rejected += 1;
            }
            Err(CheckedAppendError::Store(msg)) => panic!("unexpected store error: {msg}"),
            Err(CheckedAppendError::Duplicate(d)) => panic!("unexpected duplicate: {d:?}"),
        }
    }
    assert_eq!(accepted, 1);
    assert_eq!(rejected, threads - 1);
}

#[test]
fn consumption_survives_reopening_the_ledger_as_a_new_process_state() {
    // The consumed approval is read back from the durable file by a fresh gate, with no in-memory state
    // carried over. This is the restart case that the in-process tests cannot show.
    let sk = SigningKey::from_bytes(&[6u8; 32]);
    let dir = tempfile::tempdir().unwrap();
    let path = dir
        .path()
        .join("ledger.jsonl")
        .to_str()
        .unwrap()
        .to_string();
    append_record_atomic_with_run_count(&path, signed_approval(&sk, Utc::now(), "n-1")).unwrap();
    let trust = trust(&sk);
    let digests = digests();

    let first = call("call-first");
    append_record_checked(
        &path,
        first.clone(),
        &gate(first.clone(), trust.clone(), digests.clone()),
    )
    .expect("first use accepted");

    // "Restart": nothing from the first gate is reused. Only the file and the trust configuration remain.
    let second = call("call-after-restart");
    match append_record_checked(
        &path,
        second.clone(),
        &gate(second.clone(), trust.clone(), digests.clone()),
    ) {
        Err(CheckedAppendError::Rejected(msg)) => {
            assert!(msg.contains("approval_already_consumed"), "{msg}")
        }
        other => panic!("replay after restart must be refused, got {other:?}"),
    }
}

#[test]
fn expired_approval_is_refused_on_the_real_ledger() {
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let dir = tempfile::tempdir().unwrap();
    let path = dir
        .path()
        .join("ledger.jsonl")
        .to_str()
        .unwrap()
        .to_string();
    let issued = Utc::now() - Duration::seconds(3600);
    append_record_atomic_with_run_count(&path, signed_approval(&sk, issued, "n-1")).unwrap();
    let ev = call("call-late");
    match append_record_checked(&path, ev.clone(), &gate(ev.clone(), trust(&sk), digests())) {
        Err(CheckedAppendError::Rejected(msg)) => {
            assert!(msg.contains("approval_expired"), "{msg}")
        }
        other => panic!("expired approval must be refused, got {other:?}"),
    }
}

#[test]
fn tampered_ledger_approval_is_refused() {
    // Ledger tampering: a binding field that no other check reads (the nonce) is changed after signing. The
    // signature no longer verifies, so the call is refused. (Changing the arguments digest is refused earlier,
    // with approval_arguments_modified; tests/approval_evidence_v2.rs covers that path.)
    let sk = SigningKey::from_bytes(&[8u8; 32]);
    let dir = tempfile::tempdir().unwrap();
    let path = dir
        .path()
        .join("ledger.jsonl")
        .to_str()
        .unwrap()
        .to_string();
    let mut tampered = signed_approval(&sk, Utc::now(), "n-1");
    tampered.payload["nonce"] = json!("n-tampered");
    append_record_atomic_with_run_count(&path, tampered).unwrap();
    let ev = call("call-1");
    match append_record_checked(&path, ev.clone(), &gate(ev.clone(), trust(&sk), digests())) {
        Err(CheckedAppendError::Rejected(msg)) => {
            assert!(msg.contains("approval_signature_invalid"), "{msg}")
        }
        other => panic!("tampered approval must be refused, got {other:?}"),
    }
}
