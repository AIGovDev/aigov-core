//! Regression tests for the approval-evidence v2 binding on the existing `human_approved` mechanism.
//! Real Ed25519 keys and canonical JSON are used; no mocks of the verification path.

use aigov_audit::approval_evidence::{
    binding_message, parse_trust, refusal, ApprovalContext, ApprovalTrust, APPROVAL_SCHEMA_V2,
};
use aigov_audit::schema::EvidenceEvent;
use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};

const TENANT: &str = "tenant-a";
const POLICY: &str = "policy-1";
const DIGEST: &str = "d1d1d1";

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn trust_for(sk: &SigningKey, approver: &str) -> ApprovalTrust {
    let pk = base64::engine::general_purpose::STANDARD.encode(sk.verifying_key().to_bytes());
    parse_trust(
        &json!([{
            "issuer_id": "acme",
            "approvers": [approver],
            "pubkeys_base64": [pk],
        }])
        .to_string(),
    )
    .unwrap()
}

fn kid(sk: &SigningKey) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(sk.verifying_key().to_bytes()))
}

fn event(id: &str, ty: &str, run: &str, payload: Value) -> EvidenceEvent {
    EvidenceEvent {
        event_id: id.into(),
        event_type: ty.into(),
        ts_utc: "2026-12-01T10:00:00Z".into(),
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

struct Fixture {
    sk: SigningKey,
    issued: DateTime<Utc>,
}

impl Fixture {
    fn new() -> Self {
        Fixture {
            sk: key(7),
            issued: "2026-12-01T10:00:00Z".parse().unwrap(),
        }
    }

    /// Build a signed v2 approval for `call`. `mutate` may alter fields before signing.
    fn approval(&self, lifetime_s: i64, mutate: impl FnOnce(&mut Value)) -> EvidenceEvent {
        let expires = self.issued + Duration::seconds(lifetime_s);
        let mut p = json!({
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
            "issued_at_utc": self.issued.to_rfc3339(),
            "expires_at_utc": expires.to_rfc3339(),
            "nonce": "n-1",
            "signing_kid": kid(&self.sk),
            "approval_id": "ap-1",
            "signature": "",
        });
        mutate(&mut p);
        let mut ev = event("ap-1", "human_approved", "run-1", p);
        let msg = binding_message(&ev).expect("binding");
        let sig = self.sk.sign(&msg);
        ev.payload["signature"] =
            json!(base64::engine::general_purpose::STANDARD.encode(sig.to_bytes()));
        ev
    }

    fn call(&self) -> EvidenceEvent {
        event(
            "call-1",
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

    fn ctx<'a>(
        &self,
        now: DateTime<Utc>,
        trust: &'a ApprovalTrust,
        digests: &'a [(String, String)],
    ) -> ApprovalContext<'a> {
        ApprovalContext {
            tenant_id: TENANT,
            now,
            policy_digests: digests,
            trust,
            require_v2: false,
            max_lifetime_seconds: 300,
        }
    }
}

fn digests() -> Vec<(String, String)> {
    vec![(POLICY.to_string(), DIGEST.to_string())]
}

fn check(
    fx: &Fixture,
    events: &[EvidenceEvent],
    trust: &ApprovalTrust,
    now: DateTime<Utc>,
) -> Option<&'static str> {
    let d = digests();
    refusal(events, &fx.call(), &fx.ctx(now, trust, &d))
}

#[test]
fn valid_approval_is_accepted() {
    let fx = Fixture::new();
    let trust = trust_for(&fx.sk, "alice");
    let events = vec![fx.approval(300, |_| {})];
    assert_eq!(
        check(&fx, &events, &trust, fx.issued + Duration::seconds(10)),
        None
    );
}

#[test]
fn expired_approval_is_refused() {
    let fx = Fixture::new();
    let trust = trust_for(&fx.sk, "alice");
    let events = vec![fx.approval(300, |_| {})];
    assert_eq!(
        check(&fx, &events, &trust, fx.issued + Duration::seconds(300)),
        Some("approval_expired")
    );
}

#[test]
fn not_yet_valid_approval_is_refused() {
    let fx = Fixture::new();
    let trust = trust_for(&fx.sk, "alice");
    let events = vec![fx.approval(300, |_| {})];
    assert_eq!(
        check(&fx, &events, &trust, fx.issued - Duration::seconds(1)),
        Some("approval_not_yet_valid")
    );
}

#[test]
fn lifetime_beyond_the_configured_maximum_is_refused() {
    let fx = Fixture::new();
    let trust = trust_for(&fx.sk, "alice");
    let events = vec![fx.approval(301, |_| {})];
    assert_eq!(
        check(&fx, &events, &trust, fx.issued + Duration::seconds(1)),
        Some("approval_lifetime_exceeded")
    );
}

#[test]
fn modified_action_arguments_are_refused() {
    let fx = Fixture::new();
    let trust = trust_for(&fx.sk, "alice");
    let events = vec![fx.approval(300, |_| {})];
    let mut call = fx.call();
    call.payload["args_binding_hash"] = json!("args-tampered");
    let d = digests();
    let r = refusal(
        &events,
        &call,
        &fx.ctx(fx.issued + Duration::seconds(1), &trust, &d),
    );
    assert_eq!(r, Some("approval_arguments_modified"));
}

#[test]
fn cross_tenant_approval_is_refused() {
    let fx = Fixture::new();
    let trust = trust_for(&fx.sk, "alice");
    let events = vec![fx.approval(300, |p| p["tenant_id"] = json!("tenant-b"))];
    assert_eq!(
        check(&fx, &events, &trust, fx.issued + Duration::seconds(1)),
        Some("approval_cross_tenant")
    );
}

#[test]
fn action_and_scope_must_match_the_call() {
    let fx = Fixture::new();
    let trust = trust_for(&fx.sk, "alice");
    let events = vec![fx.approval(300, |p| p["scope"] = json!("tool:other"))];
    assert_eq!(
        check(&fx, &events, &trust, fx.issued + Duration::seconds(1)),
        Some("approval_scope_mismatch")
    );
}

#[test]
fn stale_policy_revision_is_refused() {
    let fx = Fixture::new();
    let trust = trust_for(&fx.sk, "alice");
    let events = vec![fx.approval(300, |p| p["policy_revision_digest"] = json!("old-digest"))];
    assert_eq!(
        check(&fx, &events, &trust, fx.issued + Duration::seconds(1)),
        Some("approval_stale_policy_revision")
    );
}

#[test]
fn revoked_key_is_refused() {
    let fx = Fixture::new();
    let k = kid(&fx.sk);
    let pk = base64::engine::general_purpose::STANDARD.encode(fx.sk.verifying_key().to_bytes());
    let trust = parse_trust(&json!([{
        "issuer_id": "acme", "approvers": ["alice"], "pubkeys_base64": [pk], "revoked_kids": [k],
    }]).to_string()).unwrap();
    let events = vec![fx.approval(300, |_| {})];
    assert_eq!(
        check(&fx, &events, &trust, fx.issued + Duration::seconds(1)),
        Some("approval_key_revoked")
    );
}

#[test]
fn untrusted_key_is_refused() {
    let fx = Fixture::new();
    let other = key(9);
    let trust = trust_for(&other, "alice");
    let events = vec![fx.approval(300, |_| {})];
    assert_eq!(
        check(&fx, &events, &trust, fx.issued + Duration::seconds(1)),
        Some("approval_key_untrusted")
    );
}

#[test]
fn unauthorized_approver_is_refused() {
    let fx = Fixture::new();
    let trust = trust_for(&fx.sk, "bob");
    let events = vec![fx.approval(300, |_| {})];
    assert_eq!(
        check(&fx, &events, &trust, fx.issued + Duration::seconds(1)),
        Some("approval_approver_unauthorized")
    );
}

#[test]
fn tampered_binding_field_breaks_the_signature() {
    let fx = Fixture::new();
    let trust = trust_for(&fx.sk, "alice");
    // The signature covers the nonce; changing it after signing must fail verification.
    let events = vec![fx.approval(300, |p| p["nonce"] = json!("n-changed-after-signing"))];
    // The approval was signed with the original nonce only if the mutate ran before signing; here it ran
    // before signing, so the signature is valid. Re-sign with a different message to force a mismatch.
    let mut ev = events[0].clone();
    ev.payload["expires_at_utc"] = json!("2026-12-01T10:04:00Z");
    assert_eq!(
        check(&fx, &[ev], &trust, fx.issued + Duration::seconds(1)),
        Some("approval_signature_invalid")
    );
}

#[test]
fn nonce_reuse_across_approvals_of_a_run_is_refused() {
    let fx = Fixture::new();
    let trust = trust_for(&fx.sk, "alice");
    let mut first = fx.approval(300, |_| {});
    first.event_id = "ap-0".into();
    // Same nonce on a second, otherwise valid approval.
    let second = fx.approval(300, |_| {});
    let events = vec![first, second];
    let d = digests();
    let mut call = fx.call();
    call.payload["approval_event_id"] = json!("ap-1");
    let r = refusal(
        &events,
        &call,
        &fx.ctx(fx.issued + Duration::seconds(1), &trust, &d),
    );
    assert_eq!(r, Some("approval_nonce_reused"));
}

#[test]
fn approval_from_another_run_is_refused() {
    let fx = Fixture::new();
    let trust = trust_for(&fx.sk, "alice");
    let mut ev = fx.approval(300, |_| {});
    ev.run_id = "run-2".into();
    assert_eq!(
        check(&fx, &[ev], &trust, fx.issued + Duration::seconds(1)),
        Some("approval_run_mismatch")
    );
}

#[test]
fn no_trusted_approver_refuses_every_v2_approval() {
    let fx = Fixture::new();
    let trust = ApprovalTrust::default();
    let events = vec![fx.approval(300, |_| {})];
    assert_eq!(
        check(&fx, &events, &trust, fx.issued + Duration::seconds(1)),
        Some("approval_approver_unauthorized")
    );
}

#[test]
fn legacy_approval_obeys_the_explicit_require_v2_policy() {
    let fx = Fixture::new();
    let legacy = event(
        "ap-1",
        "human_approved",
        "run-1",
        json!({
            "decision": "approve", "tool_call_id": "tc-1",
        }),
    );
    let trust = ApprovalTrust::default();
    let d = digests();
    let mut ctx = fx.ctx(fx.issued, &trust, &d);

    // With v2 not required, legacy approvals keep their historical behavior.
    assert_eq!(refusal(&[legacy.clone()], &fx.call(), &ctx), None);

    // Operators can explicitly require v2; legacy approvals then fail closed.
    ctx.require_v2 = true;
    assert_eq!(
        refusal(&[legacy], &fx.call(), &ctx),
        Some("approval_legacy_refused")
    );
}

#[test]
fn an_approval_already_consumed_by_a_call_is_refused() {
    let fx = Fixture::new();
    let trust = trust_for(&fx.sk, "alice");
    let mut used = fx.call();
    used.event_id = "call-0".into();
    let events = vec![fx.approval(300, |_| {}), used];
    assert_eq!(
        check(&fx, &events, &trust, fx.issued + Duration::seconds(1)),
        Some("approval_already_consumed")
    );
}

#[test]
fn a_revoked_approval_is_refused() {
    let fx = Fixture::new();
    let trust = trust_for(&fx.sk, "alice");
    let mut revoke = event(
        "rv-1",
        "human_approval_revoked",
        "run-1",
        json!({"approval_event_id": "ap-1"}),
    );
    revoke.payload["reason"] = json!("withdrawn");
    let events = vec![fx.approval(300, |_| {}), revoke];
    assert_eq!(
        check(&fx, &events, &trust, fx.issued + Duration::seconds(1)),
        Some("approval_revoked")
    );
}

#[test]
fn changed_materialized_branch_cannot_use_the_original_approval() {
    use aigov_audit::canonical_json::{canonical_json_bytes, sha256_hex_bytes};

    let digest = |arguments: &Value| sha256_hex_bytes(&canonical_json_bytes(arguments));
    let approved = json!({"repository": "example/project", "base": "main"});
    let reordered = json!({"base": "main", "repository": "example/project"});
    let changed = json!({"repository": "example/project", "base": "release"});
    assert_eq!(digest(&approved), digest(&reordered));
    assert_ne!(digest(&approved), digest(&changed));

    let fx = Fixture::new();
    let trust = trust_for(&fx.sk, "alice");
    let approval = fx.approval(300, |p| p["arguments_digest"] = json!(digest(&approved)));
    let mut call = fx.call();
    let d = digests();
    let ctx = fx.ctx(fx.issued + Duration::seconds(1), &trust, &d);

    call.payload["args_binding_hash"] = json!(digest(&reordered));
    assert_eq!(refusal(&[approval.clone()], &call, &ctx), None);

    call.payload["args_binding_hash"] = json!(digest(&changed));
    assert_eq!(
        refusal(&[approval], &call, &ctx),
        Some("approval_arguments_modified")
    );
}

#[test]
fn consumed_approval_cannot_authorize_a_second_dispatch() {
    let fx = Fixture::new();
    let trust = trust_for(&fx.sk, "alice");
    let approval = fx.approval(300, |_| {});
    let first_call = fx.call();
    let mut second_call = first_call.clone();
    second_call.event_id = "call-2".into();
    let d = digests();
    let ctx = fx.ctx(fx.issued + Duration::seconds(1), &trust, &d);

    assert_eq!(refusal(&[approval.clone()], &first_call, &ctx), None);
    assert_eq!(
        refusal(&[approval, first_call], &second_call, &ctx),
        Some("approval_already_consumed")
    );
}
