//! Hybrid-signed evidence manifests: the manifest binds evidence bytes, policy revisions, a checkpoint and the trust state.
//! Each mismatch is refused, and a manifest judged at its own key time stays valid after the key is later revoked.
mod common;

use aigov_audit::audit_store::{genesis_hash, ChainSnapshot};
use aigov_audit::crypto_trust::{load_trust, public_keys_for_seeds, TrustStore};
use aigov_audit::evidence_manifest::{
    build_manifest_payload, sign_manifest, verify_manifest, SignedManifest,
};
use aigov_audit::ledger_checkpoint::{
    build_payload, sign_checkpoint, Checkpoint, CheckpointSigner,
};
use aigov_audit::registry_snapshot::{build_snapshot_payload, sign_snapshot, Snapshot};
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{DateTime, Utc};
use serde_json::{json, Value};

const ADM_ED: [u8; 32] = [0xa1; 32];
const ADM_ML: [u8; 32] = [0xa2; 32];
const OP_ED: [u8; 32] = [0xa3; 32];
const OP_ML: [u8; 32] = [0xa4; 32];
const M_ED: [u8; 32] = [0xa5; 32];
const M_ML: [u8; 32] = [0xa6; 32];

fn at(s: &str) -> DateTime<Utc> {
    s.parse().unwrap()
}

fn now() -> DateTime<Utc> {
    at("2030-01-01T00:00:00Z")
}

fn key(ed: &[u8; 32], ml: &[u8; 32], purposes: &[&str], revoked: Option<&str>) -> Value {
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

/// Trust for signing and verifying manifests: the manifest signer (optionally revoked) and the operator (checkpoints only).
fn trust(manifest_revoked: Option<&str>) -> TrustStore {
    load_trust(&json!({
        "schema": "aigov.crypto_trust.v2",
        "issuers": [
            {"issuer_id": "ops", "keys": [
                key(&M_ED, &M_ML, &["evidence_manifest"], manifest_revoked),
                key(&OP_ED, &OP_ML, &["ledger_checkpoint"], None),
            ]},
            {"issuer_id": "root", "keys": [key(&ADM_ED, &ADM_ML, &["registry_snapshot"], None)]}
        ]
    }))
    .unwrap()
}

fn signer<'a>(
    issuer: &'a str,
    name: &'a str,
    ed: &'a [u8; 32],
    ml: &'a [u8; 32],
    t: &'a TrustStore,
) -> CheckpointSigner<'a> {
    CheckpointSigner {
        issuer_id: issuer,
        signer: name,
        created_at_utc: "2029-01-01T00:00:00Z",
        ed25519_seed: ed,
        ml_dsa_65_seed: ml,
        trust: t,
        now: at("2029-01-01T00:00:00Z"),
    }
}

fn checkpoint(t: &TrustStore) -> Checkpoint {
    let head = genesis_hash().to_string();
    let snap = ChainSnapshot {
        record_count: 0,
        head_hash: head,
        record_hashes: vec![],
    };
    let payload = build_payload("ledger-main", 0, None, &snap).unwrap();
    let envelope =
        sign_checkpoint(&payload, &signer("ops", "operator", &OP_ED, &OP_ML, t)).unwrap();
    Checkpoint { envelope, payload }
}

fn snapshots(t: &TrustStore, n: usize) -> Vec<Snapshot> {
    let reg = json!({"schema": "aigov.crypto_trust.v2", "issuers": [{"issuer_id": "ops", "keys": [key(&OP_ED, &OP_ML, &["ledger_checkpoint"], None)]}]});
    let admin = signer("root", "registry-admin", &ADM_ED, &ADM_ML, t);
    let mut out: Vec<Snapshot> = Vec::new();
    for i in 0..n {
        let prev = out.last().map(|s| s.payload.clone());
        let payload = build_snapshot_payload(&reg, i as u64, prev.as_ref()).unwrap();
        out.push(sign_snapshot(&payload, &reg, &admin).unwrap());
    }
    out
}

fn policy() -> Vec<Value> {
    vec![json!({"policy_id": "gov-main", "revision": 7, "digest_sha256": "a".repeat(64)})]
}

const EVIDENCE: [(&str, &[u8]); 2] = [
    ("report.json", b"{\"decision\":\"approved\"}"),
    ("model_card.md", b"# card"),
];

fn make(
    t: &TrustStore,
    cps: &[Checkpoint],
    snaps: &[Snapshot],
    ev: &[(&str, &[u8])],
) -> SignedManifest {
    let payload = build_manifest_payload("manifest-1", ev, &policy(), &cps[0], snaps).unwrap();
    sign_manifest(&payload, &signer("ops", "manifest-signer", &M_ED, &M_ML, t)).unwrap()
}

#[test]
fn a_manifest_verifies_against_its_evidence_checkpoint_and_trust_state() {
    let t = trust(None);
    let cps = vec![checkpoint(&t)];
    let snaps = snapshots(&t, 2);
    let m = make(&t, &cps, &snaps, &EVIDENCE);
    let v = verify_manifest(&m, &EVIDENCE, &cps, &snaps, &t, &t, now(), now()).unwrap();
    assert_eq!(v.items, 2);
    assert_eq!(v.policy_revisions, 1);
}

#[test]
fn altered_evidence_is_refused() {
    let t = trust(None);
    let cps = vec![checkpoint(&t)];
    let snaps = snapshots(&t, 1);
    let m = make(&t, &cps, &snaps, &EVIDENCE);
    let changed: [(&str, &[u8]); 2] = [
        ("report.json", b"{\"decision\":\"denied\"}"),
        ("model_card.md", b"# card"),
    ];
    let err = verify_manifest(&m, &changed, &cps, &snaps, &t, &t, now(), now()).unwrap_err();
    assert!(err.contains("altered"), "{err}");
}

#[test]
fn a_missing_or_extra_evidence_item_is_refused() {
    let t = trust(None);
    let cps = vec![checkpoint(&t)];
    let snaps = snapshots(&t, 1);
    let m = make(&t, &cps, &snaps, &EVIDENCE);
    let missing: [(&str, &[u8]); 1] = [("report.json", b"{\"decision\":\"approved\"}")];
    assert!(verify_manifest(&m, &missing, &cps, &snaps, &t, &t, now(), now()).is_err());
    let extra: [(&str, &[u8]); 3] = [EVIDENCE[0], EVIDENCE[1], ("extra.txt", b"x")];
    assert!(verify_manifest(&m, &extra, &cps, &snaps, &t, &t, now(), now()).is_err());
}

#[test]
fn a_checkpoint_not_in_the_presented_chain_is_refused() {
    let t = trust(None);
    let cps = vec![checkpoint(&t)];
    let snaps = snapshots(&t, 1);
    let m = make(&t, &cps, &snaps, &EVIDENCE);
    let err = verify_manifest(&m, &EVIDENCE, &[], &snaps, &t, &t, now(), now()).unwrap_err();
    assert!(err.contains("not in the presented chain"), "{err}");
}

#[test]
fn a_manifest_that_commits_to_more_snapshots_than_exist_is_a_registry_rollback() {
    let t = trust(None);
    let cps = vec![checkpoint(&t)];
    let snaps = snapshots(&t, 3);
    let m = make(&t, &cps, &snaps, &EVIDENCE);
    let err = verify_manifest(&m, &EVIDENCE, &cps, &snaps[..1], &t, &t, now(), now()).unwrap_err();
    assert!(err.contains("rollback of the registry"), "{err}");
}

#[test]
fn a_tampered_policy_revision_breaks_the_signature() {
    let t = trust(None);
    let cps = vec![checkpoint(&t)];
    let snaps = snapshots(&t, 1);
    let mut m = make(&t, &cps, &snaps, &EVIDENCE);
    m.payload["policy_revisions"][0]["revision"] = json!(6);
    assert!(verify_manifest(&m, &EVIDENCE, &cps, &snaps, &t, &t, now(), now()).is_err());
}

#[test]
fn the_operator_key_cannot_sign_a_manifest() {
    let t = trust(None);
    let cps = vec![checkpoint(&t)];
    let payload = build_manifest_payload("manifest-1", &EVIDENCE, &policy(), &cps[0], &[]).unwrap();
    let err = sign_manifest(&payload, &signer("ops", "operator", &OP_ED, &OP_ML, &t)).unwrap_err();
    assert!(err.contains("no_key_for_purpose"), "{err}");
}

#[test]
fn a_manifest_stays_valid_at_its_key_time_after_the_key_is_revoked() {
    // Signed on 2029-03-01, while the manifest key was active. The key is revoked on 2029-06-01.
    let before = trust(None);
    let cps = vec![checkpoint(&before)];
    let snaps = snapshots(&before, 1);
    let m = make(&before, &cps, &snaps, &EVIDENCE);
    let revoked = trust(Some("2029-06-01T00:00:00Z"));
    // Judged at the time it was made: valid.
    verify_manifest(
        &m,
        &EVIDENCE,
        &cps,
        &snaps,
        &revoked,
        &revoked,
        now(),
        at("2029-03-01T00:00:00Z"),
    )
    .unwrap();
    // Judged now, after revocation: refused.
    let err = verify_manifest(
        &m,
        &EVIDENCE,
        &cps,
        &snaps,
        &revoked,
        &revoked,
        now(),
        now(),
    )
    .unwrap_err();
    assert_eq!(err, "key_revoked");
}

/// A key rotated out: the old manifest key expires on 2029-06-01 and a new key is active from 2029-06-01. A manifest signed
/// by the old key stays valid at its own time; judged now it is refused as expired, and a manifest signed by the new key is
/// valid now.
#[test]
fn rotation_and_expiry_keep_historical_manifests_verifiable_at_their_key_time() {
    use aigov_audit::crypto_trust::load_trust;
    let t_old = load_trust(&json!({"schema": "aigov.crypto_trust.v2", "issuers": [{"issuer_id": "ops", "keys": [
        {
            "profile": "hybrid-v1",
            "ed25519_public_key_base64": STANDARD.encode(public_keys_for_seeds(&M_ED, &M_ML).unwrap().0),
            "ml_dsa_65_public_key_base64": STANDARD.encode(public_keys_for_seeds(&M_ED, &M_ML).unwrap().1),
            "purposes": ["evidence_manifest"],
            "active_from_utc": "2020-01-01T00:00:00Z",
            "active_until_utc": "2029-06-01T00:00:00Z",
            "revoked_at_utc": null
        },
        key(&OP_ED, &OP_ML, &["ledger_checkpoint"], None),
    ]},
    {"issuer_id": "root", "keys": [key(&ADM_ED, &ADM_ML, &["registry_snapshot"], None)]}]}))
    .unwrap();
    let cps = vec![checkpoint(&t_old)];
    let snaps = snapshots(&t_old, 1);
    let m_old = make(&t_old, &cps, &snaps, &EVIDENCE);
    // Judged at its own time, before expiry: valid.
    verify_manifest(
        &m_old,
        &EVIDENCE,
        &cps,
        &snaps,
        &t_old,
        &t_old,
        now(),
        at("2029-03-01T00:00:00Z"),
    )
    .unwrap();
    // Judged now: refused, the key expired on 2029-06-01.
    let err = verify_manifest(
        &m_old,
        &EVIDENCE,
        &cps,
        &snaps,
        &t_old,
        &t_old,
        now(),
        now(),
    )
    .unwrap_err();
    assert_eq!(err, "key_expired");
    // The rotated-in key (active from 2029-06-01) signs a manifest that is valid now.
    let t_new = trust(None);
    let m_new = make(&t_new, &cps, &snaps, &EVIDENCE);
    verify_manifest(
        &m_new,
        &EVIDENCE,
        &cps,
        &snaps,
        &t_new,
        &t_new,
        now(),
        now(),
    )
    .unwrap();
}
