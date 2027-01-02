//! Hybrid-signed authorizations, human approvals and revocations: each acceptance and each refusal, with the reason named.
use aigov_audit::authorization_hybrid::{
    approval_revoked_ids, args_binding, authorization_digest, build_approval, build_approval_revocation, build_authorization,
    build_revocation, revoked_ids, sign_approval, sign_approval_revocation, sign_authorization, sign_revocation, verify_approval,
    verify_authorization, Action, AuthorizationFields, KnownState, Signed, Times,
};
use aigov_audit::crypto_trust::{load_trust, public_keys_for_seeds, TrustStore};
use aigov_audit::ledger_checkpoint::CheckpointSigner;
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use std::collections::HashSet;

const CORE: ([u8; 32], [u8; 32]) = ([0x61; 32], [0x62; 32]);
const APPROVER: ([u8; 32], [u8; 32]) = ([0x63; 32], [0x64; 32]);
const REVOKER: ([u8; 32], [u8; 32]) = ([0x65; 32], [0x66; 32]);
const OTHER_TENANT_CORE: ([u8; 32], [u8; 32]) = ([0x67; 32], [0x68; 32]);
const APPROVAL_REVOKER: ([u8; 32], [u8; 32]) = ([0x69; 32], [0x6a; 32]);

const NOW: &str = "2030-01-01T00:00:00Z";

fn at(s: &str) -> DateTime<Utc> {
    s.parse().unwrap()
}

fn key(
    seeds: ([u8; 32], [u8; 32]),
    purpose: &str,
    tenants: &[&str],
    revoked: Option<&str>,
) -> Value {
    let (e, m) = public_keys_for_seeds(&seeds.0, &seeds.1).unwrap();
    json!({"profile": "hybrid-v1", "ed25519_public_key_base64": STANDARD.encode(e), "ml_dsa_65_public_key_base64": STANDARD.encode(m), "purposes": [purpose], "tenants": tenants, "active_from_utc": "2020-01-01T00:00:00Z", "active_until_utc": null, "revoked_at_utc": revoked})
}

/// A v3 trust root: a core key and an approver key and a revoker, all scoped to tenant t1, and a core key scoped to t2.
fn trust(core_revoked: Option<&str>) -> TrustStore {
    load_trust(&json!({"schema": "aigov.crypto_trust.v3", "issuers": [
        {"issuer_id": "core", "keys": [key(CORE, "execution_authorization", &["t1"], core_revoked), key(OTHER_TENANT_CORE, "execution_authorization", &["t2"], None)]},
        {"issuer_id": "approvals", "keys": [key(APPROVER, "human_approval", &["t1"], None)]},
        {"issuer_id": "revocations", "keys": [key(REVOKER, "authorization_revocation", &["t1"], None)]},
        {"issuer_id": "approval-revocations", "keys": [key(APPROVAL_REVOKER, "approval_revocation", &["t1"], None)]},
    ]}))
    .unwrap()
}

fn signer<'a>(
    issuer: &'a str,
    seeds: &'a ([u8; 32], [u8; 32]),
    t: &'a TrustStore,
) -> CheckpointSigner<'a> {
    CheckpointSigner {
        issuer_id: issuer,
        signer: issuer,
        created_at_utc: "2029-12-31T12:00:00Z",
        ed25519_seed: &seeds.0,
        ml_dsa_65_seed: &seeds.1,
        trust: t,
        now: at("2029-12-31T12:00:00Z"),
    }
}

/// The raw trust-layer signer, without this crate's wrapper. It produces what a faulty or hostile issuer could produce.
fn raw_sign(
    purpose: &str,
    payload: &Value,
    seeds: &([u8; 32], [u8; 32]),
    issuer: &str,
    t: &TrustStore,
) -> Signed {
    use aigov_audit::crypto_trust::{sign_envelope, SignRequest};
    let envelope = sign_envelope(&SignRequest {
        purpose,
        issuer_id: issuer,
        signer: issuer,
        created_at_utc: "2029-12-31T12:00:00Z",
        expires_at_utc: None,
        payload,
        ed25519_seed: &seeds.0,
        ml_dsa_65_seed: &seeds.1,
        trust: t,
        now: at("2029-12-31T12:00:00Z"),
        profile: "hybrid-v1",
        policy_bundle_digest: None,
    })
    .unwrap();
    Signed {
        envelope,
        payload: payload.clone(),
    }
}

fn args_hash() -> String {
    args_binding(&json!({"path": "/tmp/report.txt", "mode": "w"})).unwrap()
}

fn act<'a>(tenant: &'a str, tool: &'a str, hash: &'a str, audience: &'a str) -> Action<'a> {
    Action {
        tenant,
        tool_name: tool,
        args_binding_hash: hash,
        executor_audience: audience,
    }
}

/// A valid approval for t1 and the default call, and an authorization that names it.
fn issued(t: &TrustStore, hash: &str) -> (Signed, Signed) {
    issued_under(t, hash, None)
}

fn issued_under(t: &TrustStore, hash: &str, fencing_epoch: Option<u64>) -> (Signed, Signed) {
    let approval = sign_approval(
        &build_approval(
            "appr-1",
            "t1",
            "alice",
            "write_file",
            hash,
            "2029-12-31T12:00:00Z",
            "2030-06-01T00:00:00Z",
        ),
        &signer("approvals", &APPROVER, t),
    )
    .unwrap();
    let auth = sign_authorization(
        &build_authorization(&AuthorizationFields {
            authorization_id: "auth-1",
            tenant: "t1",
            run_id: "run-1",
            tool_name: "write_file",
            args_binding_hash: hash,
            executor_audience: "executor-a",
            approval_id: "appr-1",
            issued_at_utc: "2029-12-31T12:00:00Z",
            expires_at_utc: "2030-01-02T00:00:00Z",
            fencing_epoch,
        }),
        &signer("core", &CORE, t),
    )
    .unwrap();
    (auth, approval)
}

fn times_at(now: &str) -> Times {
    Times {
        now: at(now),
        key_time: at(now),
    }
}

fn accept(
    a: &Signed,
    ap: &Signed,
    t: &TrustStore,
    action: &Action,
    st: &KnownState,
) -> Result<String, String> {
    verify_authorization(a, ap, t, times_at(NOW), action, st)
}

#[test]
fn a_valid_authorization_with_its_approval_is_accepted() {
    let t = trust(None);
    let h = args_hash();
    let (auth, ap) = issued(&t, &h);
    assert_eq!(
        accept(
            &auth,
            &ap,
            &t,
            &act("t1", "write_file", &h, "executor-a"),
            &KnownState::default()
        )
        .unwrap(),
        "auth-1"
    );
}

#[test]
fn an_authorization_is_refused_when_expired_or_not_yet_valid() {
    let t = trust(None);
    let h = args_hash();
    let (auth, ap) = issued(&t, &h);
    let a = act("t1", "write_file", &h, "executor-a");
    let late = verify_authorization(
        &auth,
        &ap,
        &t,
        times_at("2030-01-02T00:00:00Z"),
        &a,
        &KnownState::default(),
    );
    assert_eq!(late.unwrap_err(), "authorization_expired");
    let early = verify_authorization(
        &auth,
        &ap,
        &t,
        times_at("2029-12-30T00:00:00Z"),
        &a,
        &KnownState::default(),
    );
    assert_eq!(early.unwrap_err(), "not_yet_valid");
}

#[test]
fn every_binding_is_checked_tool_arguments_audience_and_tenant() {
    let t = trust(None);
    let h = args_hash();
    let (auth, ap) = issued(&t, &h);
    let st = KnownState::default();
    assert!(accept(
        &auth,
        &ap,
        &t,
        &act("t1", "write_file", &h, "executor-a"),
        &st
    )
    .is_ok());
    assert_eq!(
        accept(
            &auth,
            &ap,
            &t,
            &act("t1", "delete_file", &h, "executor-a"),
            &st
        )
        .unwrap_err(),
        "action_mismatch"
    );
    let other_args = args_binding(&json!({"path": "/etc/passwd"})).unwrap();
    assert_eq!(
        accept(
            &auth,
            &ap,
            &t,
            &act("t1", "write_file", &other_args, "executor-a"),
            &st
        )
        .unwrap_err(),
        "argument_mismatch"
    );
    assert_eq!(
        accept(
            &auth,
            &ap,
            &t,
            &act("t1", "write_file", &h, "executor-b"),
            &st
        )
        .unwrap_err(),
        "audience_mismatch"
    );
    assert_eq!(
        accept(
            &auth,
            &ap,
            &t,
            &act("t2", "write_file", &h, "executor-a"),
            &st
        )
        .unwrap_err(),
        "tenant_mismatch"
    );
}

#[test]
fn a_revoked_authorization_is_refused_and_a_not_yet_effective_revocation_is_not_applied() {
    let t = trust(None);
    let h = args_hash();
    let (auth, ap) = issued(&t, &h);
    let rev = sign_revocation(
        &build_revocation("rev-1", "t1", &["auth-1"], "2029-12-31T23:00:00Z"),
        &signer("revocations", &REVOKER, &t),
    )
    .unwrap();
    let ids = revoked_ids(&rev, &t, at(NOW), at(NOW), "t1").unwrap();
    assert!(ids.contains("auth-1"));
    let st = KnownState {
        revoked: ids,
        consumed: HashSet::new(),
        revoked_approvals: HashSet::new(),
        current_epoch: None,
    };
    assert_eq!(
        accept(
            &auth,
            &ap,
            &t,
            &act("t1", "write_file", &h, "executor-a"),
            &st
        )
        .unwrap_err(),
        "authorization_revoked"
    );

    let future = sign_revocation(
        &build_revocation("rev-2", "t1", &["auth-1"], "2030-02-01T00:00:00Z"),
        &signer("revocations", &REVOKER, &t),
    )
    .unwrap();
    assert!(
        revoked_ids(&future, &t, at(NOW), at(NOW), "t1")
            .unwrap()
            .is_empty(),
        "a revocation not yet effective revokes nothing"
    );
}

#[test]
fn a_revocation_for_another_tenant_is_refused() {
    let t = trust(None);
    // The revoker key is scoped to t1: the signer refuses a t2 revocation made with it, and a verifier refuses such an artifact too.
    let rev = sign_revocation(
        &build_revocation("rev-3", "t2", &["auth-1"], "2029-12-31T23:00:00Z"),
        &signer("revocations", &REVOKER, &t),
    );
    assert!(rev.is_err(), "the signer refuses a mis-scoped revocation");
    let forged = Signed {
        envelope: json!({"purpose": "authorization_revocation"}),
        payload: json!({}),
    };
    assert!(revoked_ids(&forged, &t, at(NOW), at(NOW), "t1").is_err());
}

#[test]
fn a_replayed_authorization_is_refused() {
    let t = trust(None);
    let h = args_hash();
    let (auth, ap) = issued(&t, &h);
    let st = KnownState {
        revoked: HashSet::new(),
        consumed: HashSet::from(["auth-1".to_string()]),
        revoked_approvals: HashSet::new(),
        current_epoch: None,
    };
    assert_eq!(
        accept(
            &auth,
            &ap,
            &t,
            &act("t1", "write_file", &h, "executor-a"),
            &st
        )
        .unwrap_err(),
        "authorization_replayed"
    );
}

#[test]
fn an_approval_must_match_this_call_and_be_live() {
    let t = trust(None);
    let h = args_hash();
    let (_auth, ap) = issued(&t, &h);
    let other = args_binding(&json!({"x": 1})).unwrap();
    let wrong = verify_approval(
        &ap,
        &t,
        at(NOW),
        at(NOW),
        &act("t1", "write_file", &other, "executor-a"),
    );
    assert!(wrong.unwrap_err().contains("argument_mismatch"));
    let expired = verify_approval(
        &ap,
        &t,
        at("2030-06-02T00:00:00Z"),
        at("2030-06-02T00:00:00Z"),
        &act("t1", "write_file", &h, "executor-a"),
    );
    assert!(expired.unwrap_err().contains("approval_expired"));
}

#[test]
fn an_authorization_cannot_outlive_its_approval() {
    let t = trust(None);
    let h = args_hash();
    let approval = sign_approval(
        &build_approval(
            "appr-1",
            "t1",
            "alice",
            "write_file",
            &h,
            "2029-12-31T12:00:00Z",
            "2030-01-01T06:00:00Z",
        ),
        &signer("approvals", &APPROVER, &t),
    )
    .unwrap();
    let auth = sign_authorization(
        &build_authorization(&AuthorizationFields {
            authorization_id: "auth-2",
            tenant: "t1",
            run_id: "r",
            tool_name: "write_file",
            args_binding_hash: &h,
            executor_audience: "executor-a",
            approval_id: "appr-1",
            issued_at_utc: "2029-12-31T12:00:00Z",
            expires_at_utc: "2030-01-02T00:00:00Z",
            fencing_epoch: None,
        }),
        &signer("core", &CORE, &t),
    )
    .unwrap();
    assert_eq!(
        accept(
            &auth,
            &approval,
            &t,
            &act("t1", "write_file", &h, "executor-a"),
            &KnownState::default()
        )
        .unwrap_err(),
        "authorization_outlives_approval"
    );
}

#[test]
fn an_authorization_naming_a_different_approval_is_refused() {
    let t = trust(None);
    let h = args_hash();
    let (auth, _ap) = issued(&t, &h);
    let other = sign_approval(
        &build_approval(
            "appr-OTHER",
            "t1",
            "bob",
            "write_file",
            &h,
            "2029-12-31T12:00:00Z",
            "2030-06-01T00:00:00Z",
        ),
        &signer("approvals", &APPROVER, &t),
    )
    .unwrap();
    assert_eq!(
        accept(
            &auth,
            &other,
            &t,
            &act("t1", "write_file", &h, "executor-a"),
            &KnownState::default()
        )
        .unwrap_err(),
        "approval_mismatch"
    );
}

#[test]
fn purpose_separation_holds_in_both_directions() {
    let t = trust(None);
    let h = args_hash();
    let payload = build_authorization(&AuthorizationFields {
        authorization_id: "x",
        tenant: "t1",
        run_id: "r",
        tool_name: "write_file",
        args_binding_hash: &h,
        executor_audience: "e",
        approval_id: "appr-1",
        issued_at_utc: "2029-12-31T12:00:00Z",
        expires_at_utc: "2030-01-02T00:00:00Z",
        fencing_epoch: None,
    });
    assert!(
        sign_authorization(&payload, &signer("approvals", &APPROVER, &t)).is_err(),
        "the approver key cannot sign an authorization"
    );
    let (auth, ap) = issued(&t, &h);
    // An approval presented where an authorization is expected is refused on its purpose.
    let act_t1 = act("t1", "write_file", &h, "executor-a");
    assert!(accept(&ap, &auth, &t, &act_t1, &KnownState::default())
        .unwrap_err()
        .contains("execution_authorization"));
}

#[test]
fn an_approval_for_another_tenant_is_refused_by_tenant_scope() {
    let t = trust(None);
    let h = args_hash();
    // The approver key is scoped to t1. The signer refuses a t2 approval; a mis-scoped envelope made by the raw trust-layer
    // signer must still be refused by the verifier.
    let payload = build_approval(
        "appr-x",
        "t2",
        "mallory",
        "write_file",
        &h,
        "2029-12-31T12:00:00Z",
        "2030-06-01T00:00:00Z",
    );
    assert!(sign_approval(&payload, &signer("approvals", &APPROVER, &t)).is_err());
    let raw = raw_sign("human_approval", &payload, &APPROVER, "approvals", &t);
    assert!(verify_approval(
        &raw,
        &t,
        at(NOW),
        at(NOW),
        &act("t2", "write_file", &h, "executor-a")
    )
    .unwrap_err()
    .contains("tenant_not_covered"));
}

#[test]
fn a_tampered_payload_or_a_stripped_signature_is_refused() {
    let t = trust(None);
    let h = args_hash();
    let (mut auth, ap) = issued(&t, &h);
    let a = act("t1", "write_file", &h, "executor-a");
    auth.payload["executor_audience"] = json!("executor-evil");
    assert!(accept(&auth, &ap, &t, &a, &KnownState::default()).is_err());
    let (mut stripped, ap2) = issued(&t, &h);
    let sig = stripped.envelope["signatures"]["ed25519"].clone();
    stripped.envelope["signatures"] = json!({"ed25519": sig});
    assert!(
        accept(&stripped, &ap2, &t, &a, &KnownState::default()).is_err(),
        "a classical-only signature is refused"
    );
}

#[test]
fn a_key_revoked_later_still_supports_an_authorization_judged_at_its_key_time() {
    let signing = trust(None);
    let h = args_hash();
    let (auth, ap) = issued(&signing, &h);
    let revoked_later = trust(Some("2030-06-01T00:00:00Z"));
    let a = act("t1", "write_file", &h, "executor-a");
    let at_key_time = Times {
        now: at(NOW),
        key_time: at("2029-12-31T13:00:00Z"),
    };
    assert_eq!(
        verify_authorization(
            &auth,
            &ap,
            &revoked_later,
            at_key_time,
            &a,
            &KnownState::default()
        )
        .unwrap(),
        "auth-1"
    );
    let judged_now = Times {
        now: at("2030-07-01T00:00:00Z"),
        key_time: at("2030-07-01T00:00:00Z"),
    };
    let err = verify_authorization(
        &auth,
        &ap,
        &revoked_later,
        judged_now,
        &a,
        &KnownState::default(),
    )
    .unwrap_err();
    assert!(err.contains("key_revoked"), "{err}");
}

#[test]
fn a_key_scoped_to_another_tenant_cannot_issue_for_this_tenant() {
    let t = trust(None);
    let h = args_hash();
    let approval = sign_approval(
        &build_approval(
            "appr-1",
            "t1",
            "alice",
            "write_file",
            &h,
            "2029-12-31T12:00:00Z",
            "2030-06-01T00:00:00Z",
        ),
        &signer("approvals", &APPROVER, &t),
    )
    .unwrap();
    let payload = build_authorization(&AuthorizationFields {
        authorization_id: "auth-t2",
        tenant: "t1",
        run_id: "r",
        tool_name: "write_file",
        args_binding_hash: &h,
        executor_audience: "executor-a",
        approval_id: "appr-1",
        issued_at_utc: "2029-12-31T12:00:00Z",
        expires_at_utc: "2030-01-02T00:00:00Z",
        fencing_epoch: None,
    });
    // The t2-scoped core key cannot sign for t1: the signer refuses, and the raw envelope is refused by the verifier.
    assert!(sign_authorization(&payload, &signer("core", &OTHER_TENANT_CORE, &t)).is_err());
    let raw = raw_sign(
        "execution_authorization",
        &payload,
        &OTHER_TENANT_CORE,
        "core",
        &t,
    );
    assert!(accept(
        &raw,
        &approval,
        &t,
        &act("t1", "write_file", &h, "executor-a"),
        &KnownState::default()
    )
    .unwrap_err()
    .contains("tenant_not_covered"));
}

#[test]
fn the_authorization_digest_and_the_argument_binding_are_canonical() {
    let t = trust(None);
    let h = args_hash();
    let (auth, _) = issued(&t, &h);
    assert_eq!(
        authorization_digest(&auth).unwrap(),
        authorization_digest(&auth.clone()).unwrap()
    );
    let a = args_binding(&json!({"a": 1, "b": "x"})).unwrap();
    let b = args_binding(&json!({"b": "x", "a": 1})).unwrap();
    assert_eq!(a, b, "key order does not change the argument binding");
}

// ------------------------------------------------------------------ fencing epoch (I5, I6)

fn under_epoch(current: Option<u64>) -> KnownState {
    KnownState { current_epoch: current, ..KnownState::default() }
}

#[test]
fn an_authorization_under_the_current_epoch_is_accepted() {
    let t = trust(None);
    let h = args_hash();
    let (auth, ap) = issued_under(&t, &h, Some(7));
    assert_eq!(accept(&auth, &ap, &t, &act("t1", "write_file", &h, "executor-a"), &under_epoch(Some(7))).unwrap(), "auth-1");
}

#[test]
fn an_authorization_under_a_stale_epoch_is_refused_after_a_transfer() {
    let t = trust(None);
    let h = args_hash();
    let (auth, ap) = issued_under(&t, &h, Some(7));
    assert_eq!(
        accept(&auth, &ap, &t, &act("t1", "write_file", &h, "executor-a"), &under_epoch(Some(8))).unwrap_err(),
        "fencing_epoch_stale"
    );
}

#[test]
fn with_fencing_configured_an_authorization_without_an_epoch_is_refused() {
    let t = trust(None);
    let h = args_hash();
    let (auth, ap) = issued_under(&t, &h, None);
    assert_eq!(
        accept(&auth, &ap, &t, &act("t1", "write_file", &h, "executor-a"), &under_epoch(Some(7))).unwrap_err(),
        "fencing_epoch_missing"
    );
}

#[test]
fn without_fencing_an_authorization_carrying_an_epoch_is_refused_because_it_cannot_be_confirmed() {
    let t = trust(None);
    let h = args_hash();
    let (auth, ap) = issued_under(&t, &h, Some(7));
    assert_eq!(
        accept(&auth, &ap, &t, &act("t1", "write_file", &h, "executor-a"), &under_epoch(None)).unwrap_err(),
        "fencing_unconfigured"
    );
}

#[test]
fn a_historical_authorization_without_fencing_still_verifies_when_fencing_is_off() {
    let t = trust(None);
    let h = args_hash();
    let (auth, ap) = issued_under(&t, &h, None);
    assert!(accept(&auth, &ap, &t, &act("t1", "write_file", &h, "executor-a"), &under_epoch(None)).is_ok());
}

#[test]
fn the_epoch_is_covered_by_the_signature() {
    let t = trust(None);
    let h = args_hash();
    let (mut auth, ap) = issued_under(&t, &h, Some(7));
    // Raising the epoch to the current one in the payload must break the signature, not just pass the epoch check.
    auth.payload["fencing_epoch"] = serde_json::json!(8);
    assert!(accept(&auth, &ap, &t, &act("t1", "write_file", &h, "executor-a"), &under_epoch(Some(8))).is_err());
}


// ------------------------------------------------------------------ boundaries (mutation sweep: exact instants)

fn issued_timed(t: &TrustStore, hash: &str, auth_issued: &str, auth_expires: &str, approved: &str, approval_expires: &str) -> (Signed, Signed) {
    let approval = sign_approval(
        &build_approval("appr-1", "t1", "alice", "write_file", hash, approved, approval_expires),
        &signer("approvals", &APPROVER, t),
    )
    .unwrap();
    let auth = sign_authorization(
        &build_authorization(&AuthorizationFields {
            authorization_id: "auth-1",
            tenant: "t1",
            run_id: "run-1",
            tool_name: "write_file",
            args_binding_hash: hash,
            executor_audience: "executor-a",
            approval_id: "appr-1",
            issued_at_utc: auth_issued,
            expires_at_utc: auth_expires,
            fencing_epoch: None,
        }),
        &signer("core", &CORE, t),
    )
    .unwrap();
    (auth, approval)
}

#[test]
fn an_authorization_and_approval_issued_at_exactly_now_are_not_in_the_future() {
    // The boundary is "after now": an instant equal to now is valid.
    let t = trust(None);
    let h = args_hash();
    let (auth, ap) = issued_timed(&t, &h, NOW, "2030-01-02T00:00:00Z", NOW, "2030-06-01T00:00:00Z");
    assert_eq!(accept(&auth, &ap, &t, &act("t1", "write_file", &h, "executor-a"), &KnownState::default()).unwrap(), "auth-1");
}

#[test]
fn an_authorization_may_expire_exactly_with_its_approval() {
    // The authorization must not outlive its approval; expiring at the same instant is allowed.
    let t = trust(None);
    let h = args_hash();
    let (auth, ap) = issued_timed(&t, &h, "2029-12-31T12:00:00Z", "2030-06-01T00:00:00Z", "2029-12-31T12:00:00Z", "2030-06-01T00:00:00Z");
    assert!(accept(&auth, &ap, &t, &act("t1", "write_file", &h, "executor-a"), &KnownState::default()).is_ok());
}

#[test]
fn a_revocation_effective_exactly_now_applies() {
    let t = trust(None);
    let rev = sign_revocation(
        &build_revocation("rev-boundary", "t1", &["auth-1"], NOW),
        &signer("revocations", &REVOKER, &t),
    )
    .unwrap();
    let ids = revoked_ids(&rev, &t, at(NOW), at(NOW), "t1").unwrap();
    assert!(ids.contains("auth-1"), "a revocation effective at this instant is in force");
}

#[test]
fn the_digest_of_an_authorization_depends_on_its_content() {
    let t = trust(None);
    let h = args_hash();
    let (a, _) = issued(&t, &h);
    let d = authorization_digest(&a).unwrap();
    assert_eq!(d.len(), 64, "a sha-256 hex digest");
    assert!(d.bytes().all(|b| b.is_ascii_hexdigit()));
    let mut changed = a.clone();
    changed.payload["authorization_id"] = serde_json::json!("auth-other");
    assert_ne!(d, authorization_digest(&changed).unwrap(), "a different payload has a different digest");
}

#[test]
fn an_approval_revocation_effective_exactly_now_applies() {
    // The mutation sweep found the boundary untested: a revocation effective at this instant is in force.
    let t = trust(None);
    let payload = build_approval_revocation("arev-boundary", "t1", &["appr-1"], NOW);
    let rev = sign_approval_revocation(&payload, &signer("approval-revocations", &APPROVAL_REVOKER, &t)).unwrap();
    let ids = approval_revoked_ids(&rev, &t, at(NOW), at(NOW), "t1").unwrap();
    assert!(ids.contains("appr-1"), "the approval revocation is in force at its effective instant");
}

#[test]
fn an_approval_revocation_effective_later_is_not_yet_applied() {
    let t = trust(None);
    let payload = build_approval_revocation("arev-later", "t1", &["appr-1"], "2030-01-01T00:00:01Z");
    let rev = sign_approval_revocation(&payload, &signer("approval-revocations", &APPROVAL_REVOKER, &t)).unwrap();
    let ids = approval_revoked_ids(&rev, &t, at(NOW), at(NOW), "t1").unwrap();
    assert!(ids.is_empty(), "a later effective time does not apply yet");
}

