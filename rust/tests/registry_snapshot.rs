//! Historical registry snapshots: a signed chain of trust documents, with history that cannot be rewritten, and historical
//! answers that differ from current answers once a key is revoked.
mod common;

use aigov_audit::crypto_trust::{
    load_trust, public_keys_for_seeds, sign_envelope, SignRequest, TrustStore,
};
use aigov_audit::ledger_checkpoint::{CheckpointSigner, NO_PREVIOUS};
use aigov_audit::registry_snapshot::{
    build_snapshot_payload, check_snapshot_chain_extends, historical_store, sign_snapshot,
    verify_snapshot_chain, Snapshot,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{DateTime, Utc};
use serde_json::{json, Value};

const ADM_ED: [u8; 32] = [0x81; 32];
const ADM_ML: [u8; 32] = [0x82; 32];
const OP_ED: [u8; 32] = [0x83; 32];
const OP_ML: [u8; 32] = [0x84; 32];
const OP2_ED: [u8; 32] = [0x85; 32];
const OP2_ML: [u8; 32] = [0x86; 32];

fn at(s: &str) -> DateTime<Utc> {
    s.parse().unwrap()
}

fn now() -> DateTime<Utc> {
    at("2030-01-01T00:00:00Z")
}

fn key_entry(ed: &[u8; 32], ml: &[u8; 32], purposes: &[&str], revoked: Option<&str>) -> Value {
    let (e, m) = public_keys_for_seeds(ed, ml).unwrap();
    json!({
        "profile": "hybrid-v1",
        "ed25519_public_key_base64": STANDARD.encode(e),
        "ml_dsa_65_public_key_base64": STANDARD.encode(m),
        "purposes": purposes,
        "active_from_utc": "2020-01-01T00:00:00Z",
        "active_until_utc": null,
        "revoked_at_utc": revoked,
    })
}

fn registry(keys: Vec<Value>) -> Value {
    json!({"schema": "aigov.crypto_trust.v2", "issuers": [{"issuer_id": "op", "keys": keys}]})
}

/// The administrator root: outside any registry it snapshots.
fn admin_store() -> TrustStore {
    let (e, m) = public_keys_for_seeds(&ADM_ED, &ADM_ML).unwrap();
    load_trust(&json!({
        "schema": "aigov.crypto_trust.v2",
        "issuers": [{"issuer_id": "root", "keys": [{
            "profile": "hybrid-v1",
            "ed25519_public_key_base64": STANDARD.encode(e),
            "ml_dsa_65_public_key_base64": STANDARD.encode(m),
            "purposes": ["registry_snapshot"],
            "active_from_utc": "2020-01-01T00:00:00Z",
            "active_until_utc": null,
            "revoked_at_utc": null
        }]}]
    }))
    .unwrap()
}

fn admin_signer(store: &TrustStore) -> CheckpointSigner<'_> {
    CheckpointSigner {
        issuer_id: "root",
        signer: "registry-admin",
        created_at_utc: "2029-12-31T00:00:00Z",
        ed25519_seed: &ADM_ED,
        ml_dsa_65_seed: &ADM_ML,
        trust: store,
        now: now(),
    }
}

fn snap(store: &TrustStore, registries: &[Value]) -> Vec<Snapshot> {
    let signer = admin_signer(store);
    let mut out: Vec<Snapshot> = Vec::new();
    for (i, r) in registries.iter().enumerate() {
        let prev = out.last().map(|s| s.payload.clone());
        let payload = build_snapshot_payload(r, i as u64, prev.as_ref()).unwrap();
        out.push(sign_snapshot(&payload, r, &signer).unwrap());
    }
    out
}

/// A chain: R0 has the operator key active; R1 records its revocation at 2029-06-01 and adds a second key.
fn two_registries() -> Vec<Value> {
    let r0 = registry(vec![key_entry(
        &OP_ED,
        &OP_ML,
        &["ledger_checkpoint"],
        None,
    )]);
    let r1 = registry(vec![
        key_entry(
            &OP_ED,
            &OP_ML,
            &["ledger_checkpoint"],
            Some("2029-06-01T00:00:00Z"),
        ),
        key_entry(&OP2_ED, &OP2_ML, &["ledger_checkpoint"], None),
    ]);
    vec![r0, r1]
}

#[test]
fn a_valid_chain_of_snapshots_verifies_and_adding_keys_is_allowed() {
    let admin = admin_store();
    let regs = two_registries();
    let chain = snap(&admin, &regs);
    let v = verify_snapshot_chain(&chain, &admin, now(), now()).unwrap();
    assert_eq!(v.snapshots, 2);
    assert_eq!(v.head_sequence, 1);
}

#[test]
fn a_registry_changed_after_it_was_snapshotted_is_refused() {
    let admin = admin_store();
    let mut chain = snap(&admin, &two_registries());
    chain[1].registry["issuers"][0]["keys"][1]["active_from_utc"] = json!("2019-01-01T00:00:00Z");
    let err = verify_snapshot_chain(&chain, &admin, now(), now()).unwrap_err();
    assert!(err.contains("does not match its committed digest"), "{err}");
}

#[test]
fn a_key_removed_from_history_is_refused() {
    let admin = admin_store();
    let regs = vec![
        registry(vec![key_entry(
            &OP_ED,
            &OP_ML,
            &["ledger_checkpoint"],
            None,
        )]),
        registry(vec![key_entry(
            &OP2_ED,
            &OP2_ML,
            &["ledger_checkpoint"],
            None,
        )]),
    ];
    let err = verify_snapshot_chain(&snap(&admin, &regs), &admin, now(), now()).unwrap_err();
    assert!(err.contains("removed from the registry history"), "{err}");
}

#[test]
fn undoing_a_recorded_revocation_is_refused() {
    let admin = admin_store();
    let regs = vec![
        registry(vec![key_entry(
            &OP_ED,
            &OP_ML,
            &["ledger_checkpoint"],
            Some("2029-06-01T00:00:00Z"),
        )]),
        registry(vec![key_entry(
            &OP_ED,
            &OP_ML,
            &["ledger_checkpoint"],
            None,
        )]),
    ];
    let err = verify_snapshot_chain(&snap(&admin, &regs), &admin, now(), now()).unwrap_err();
    assert!(err.contains("revocation"), "{err}");
}

#[test]
fn moving_a_recorded_revocation_is_refused() {
    let admin = admin_store();
    let regs = vec![
        registry(vec![key_entry(
            &OP_ED,
            &OP_ML,
            &["ledger_checkpoint"],
            Some("2029-06-01T00:00:00Z"),
        )]),
        registry(vec![key_entry(
            &OP_ED,
            &OP_ML,
            &["ledger_checkpoint"],
            Some("2028-01-01T00:00:00Z"),
        )]),
    ];
    let err = verify_snapshot_chain(&snap(&admin, &regs), &admin, now(), now()).unwrap_err();
    assert!(err.contains("revocation"), "{err}");
}

#[test]
fn a_changed_purpose_or_window_is_a_history_rewrite() {
    let admin = admin_store();
    let regs = vec![
        registry(vec![key_entry(
            &OP_ED,
            &OP_ML,
            &["ledger_checkpoint"],
            None,
        )]),
        registry(vec![key_entry(
            &OP_ED,
            &OP_ML,
            &["ledger_checkpoint", "policy_bundle"],
            None,
        )]),
    ];
    let err = verify_snapshot_chain(&snap(&admin, &regs), &admin, now(), now()).unwrap_err();
    assert!(err.contains("purposes"), "{err}");
}

#[test]
fn a_registry_that_is_not_a_valid_trust_document_is_not_snapshotted() {
    let mut bad = registry(vec![key_entry(
        &OP_ED,
        &OP_ML,
        &["ledger_checkpoint"],
        None,
    )]);
    bad["unexpected"] = json!(true);
    assert!(build_snapshot_payload(&bad, 0, None).is_err());
}

#[test]
fn a_snapshot_with_a_broken_link_or_sequence_is_refused() {
    let admin = admin_store();
    let mut chain = snap(&admin, &two_registries());
    let mut bad_link = chain.clone();
    bad_link[1].payload["previous_snapshot_sha256"] = json!(NO_PREVIOUS);
    assert!(verify_snapshot_chain(&bad_link, &admin, now(), now()).is_err());
    chain[1].payload["snapshot_sequence"] = json!(5);
    assert!(verify_snapshot_chain(&chain, &admin, now(), now()).is_err());
}

#[test]
fn a_registry_key_cannot_sign_a_snapshot() {
    let admin = admin_store();
    let regs = two_registries();
    let payload = build_snapshot_payload(&regs[0], 0, None).unwrap();
    let op_as_admin = CheckpointSigner {
        issuer_id: "op",
        signer: "operator",
        created_at_utc: "2029-12-31T00:00:00Z",
        ed25519_seed: &OP_ED,
        ml_dsa_65_seed: &OP_ML,
        trust: &admin,
        now: now(),
    };
    let err = sign_snapshot(&payload, &regs[0], &op_as_admin).unwrap_err();
    assert!(err.contains("no_key_for_purpose"), "{err}");
}

#[test]
fn historical_and_current_answers_differ_once_a_key_is_revoked() {
    let admin = admin_store();
    let chain = snap(&admin, &two_registries());
    // An envelope the operator signed on 2029-03-01, before the 2029-06-01 revocation.
    let signed_store = historical_store(&chain, 0).unwrap();
    let envelope = sign_envelope(&SignRequest {
        purpose: "ledger_checkpoint",
        issuer_id: "op",
        signer: "operator",
        created_at_utc: "2029-03-01T00:00:00Z",
        expires_at_utc: None,
        payload: &json!({"checkpoint": "example"}),
        ed25519_seed: &OP_ED,
        ml_dsa_65_seed: &OP_ML,
        trust: &signed_store,
        now: at("2029-03-01T00:00:00Z"),
        profile: "hybrid-v1",
        policy_bundle_digest: None,
    })
    .unwrap();
    let payload = json!({"checkpoint": "example"});
    let v = aigov_audit::crypto_trust::verify_envelope_with_key_time;
    // Judged at its own time, against the registry in force then: valid.
    let then = historical_store(&chain, 0).unwrap();
    assert_eq!(
        v(
            &envelope,
            &payload,
            &then,
            now(),
            &["hybrid-v1"],
            None,
            Some(at("2029-03-01T00:00:00Z"))
        ),
        aigov_audit::crypto_trust::Reason::Ok
    );
    // Judged now, against the current registry: refused, the key is revoked.
    let current = historical_store(&chain, 1).unwrap();
    assert_eq!(
        v(
            &envelope,
            &payload,
            &current,
            now(),
            &["hybrid-v1"],
            None,
            Some(now())
        ),
        aigov_audit::crypto_trust::Reason::KeyRevoked
    );
}

#[test]
fn a_snapshot_chain_that_shrinks_or_forks_is_refused() {
    let admin = admin_store();
    let chain = snap(&admin, &two_registries());
    let head = aigov_audit::crypto_trust::payload_digest(&chain[1].payload).unwrap();
    check_snapshot_chain_extends(2, &head, &chain).unwrap();
    assert!(check_snapshot_chain_extends(2, &head, &chain[..1])
        .unwrap_err()
        .contains("shrank"));
    let other = snap(
        &admin,
        &[
            two_registries()[0].clone(),
            registry(vec![key_entry(
                &OP2_ED,
                &OP2_ML,
                &["ledger_checkpoint"],
                None,
            )]),
        ],
    );
    assert!(check_snapshot_chain_extends(2, &head, &other)
        .unwrap_err()
        .contains("diverges"));
}
