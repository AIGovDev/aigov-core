//! The independent witness: authenticated submission, append-only receipts, fork and rollback refusal, portable receipts,
//! crash recovery, tamper and downgrade refusal, and the fail-closed gate.
mod common;

use aigov_audit::audit_store::{genesis_hash, ChainSnapshot};
use aigov_audit::crypto_trust::{load_trust, public_keys_for_seeds, TrustStore};
use aigov_audit::ledger_checkpoint::{
    build_payload, sign_checkpoint, Checkpoint, CheckpointSigner,
};
use aigov_audit::witness::{require_witnessed, verify_receipts, SubmitOutcome, WitnessStore};
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use std::fs::OpenOptions;
use std::io::Write;

const OP_ED: [u8; 32] = [0xd1; 32];
const OP_ML: [u8; 32] = [0xd2; 32];
const W_ED: [u8; 32] = [0xd3; 32];
const W_ML: [u8; 32] = [0xd4; 32];
const ROGUE_ED: [u8; 32] = [0xd5; 32];
const ROGUE_ML: [u8; 32] = [0xd6; 32];

fn at(s: &str) -> DateTime<Utc> {
    s.parse().unwrap()
}

fn now() -> DateTime<Utc> {
    at("2030-01-01T00:00:00Z")
}

fn key(ed: &[u8; 32], ml: &[u8; 32], purposes: &[&str]) -> Value {
    let (e, m) = public_keys_for_seeds(ed, ml).unwrap();
    json!({
        "profile": "hybrid-v1",
        "ed25519_public_key_base64": STANDARD.encode(e),
        "ml_dsa_65_public_key_base64": STANDARD.encode(m),
        "purposes": purposes,
        "active_from_utc": "2020-01-01T00:00:00Z",
        "active_until_utc": null,
        "revoked_at_utc": null,
    })
}

/// The operator's trust root: only operator public keys. The witness holds a copy of this, never the operator's secrets.
fn operator_trust() -> TrustStore {
    load_trust(&json!({"schema": "aigov.crypto_trust.v2", "issuers": [{"issuer_id": "ops", "keys": [key(&OP_ED, &OP_ML, &["ledger_checkpoint"])]}]})).unwrap()
}

/// The witness's own trust root: the witness key only. The operator does not hold these seeds.
fn witness_trust() -> TrustStore {
    load_trust(&json!({"schema": "aigov.crypto_trust.v2", "issuers": [{"issuer_id": "witness", "keys": [key(&W_ED, &W_ML, &["ledger_anchor"])]}]})).unwrap()
}

fn operator_signer(t: &TrustStore) -> CheckpointSigner<'_> {
    CheckpointSigner {
        issuer_id: "ops",
        signer: "operator",
        created_at_utc: "2029-01-01T00:00:00Z",
        ed25519_seed: &OP_ED,
        ml_dsa_65_seed: &OP_ML,
        trust: t,
        now: at("2029-01-01T00:00:00Z"),
    }
}

fn witness_signer(t: &TrustStore) -> CheckpointSigner<'_> {
    CheckpointSigner {
        issuer_id: "witness",
        signer: "witness-1",
        created_at_utc: "2029-01-01T00:00:00Z",
        ed25519_seed: &W_ED,
        ml_dsa_65_seed: &W_ML,
        trust: t,
        now: at("2029-01-01T00:00:00Z"),
    }
}

/// A checkpoint chain of the given record counts, signed by the operator key (`signer_trust` decides which key may sign).
fn chain(counts: &[u64], heads: &[&str], t: &TrustStore) -> Vec<Checkpoint> {
    let mut out: Vec<Checkpoint> = Vec::new();
    for (seq, count) in counts.iter().enumerate() {
        let prev = out.last().map(|c| c.payload.clone());
        let snap = ChainSnapshot {
            record_count: *count,
            head_hash: if *count == 0 {
                genesis_hash().to_string()
            } else {
                heads[(*count - 1) as usize].to_string()
            },
            record_hashes: vec![],
        };
        let payload = build_payload("ledger-main", seq as u64, prev.as_ref(), &snap).unwrap();
        let envelope = sign_checkpoint(&payload, &operator_signer(t)).unwrap();
        out.push(Checkpoint { envelope, payload });
    }
    out
}

fn heads() -> Vec<&'static str> {
    vec!["h1", "h2", "h3", "h4", "h5", "h6"]
}

fn submit(
    store: &WitnessStore,
    cps: &[Checkpoint],
) -> Result<(SubmitOutcome, aigov_audit::witness::WitnessRecord), String> {
    let wt = witness_trust();
    let ot = operator_trust();
    store.submit(
        cps,
        &ot,
        &witness_signer(&wt),
        ("witness-1", "2030-01-01T00:00:00Z"),
        now(),
        now(),
    )
}

fn store_in(dir: &std::path::Path) -> WitnessStore {
    WitnessStore::open(&dir.join("receipts.jsonl")).unwrap()
}

#[test]
fn a_first_submission_issues_a_receipt_that_verifies_from_its_contents() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(dir.path());
    let ot = operator_trust();
    let cps = chain(&[2], &heads(), &ot);
    let (outcome, _) = submit(&store, &cps).unwrap();
    assert_eq!(outcome, SubmitOutcome::Issued);
    let records = store.load().unwrap();
    let v = verify_receipts(&records, &witness_trust(), &ot, now(), now()).unwrap();
    assert_eq!(v.receipts, 1);
    assert_eq!(v.head_record_count, 2);
}

#[test]
fn resubmitting_the_witnessed_checkpoint_writes_nothing_and_extending_issues_one_receipt() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(dir.path());
    let ot = operator_trust();
    let two = chain(&[1, 3], &heads(), &ot);
    submit(&store, &two).unwrap();
    let before = std::fs::read_to_string(dir.path().join("receipts.jsonl")).unwrap();
    let (again, _) = submit(&store, &two).unwrap();
    assert_eq!(again, SubmitOutcome::AlreadyWitnessed);
    assert_eq!(
        std::fs::read_to_string(dir.path().join("receipts.jsonl")).unwrap(),
        before
    );
    let three = chain(&[1, 3, 5], &heads(), &ot);
    let (outcome, _) = submit(&store, &three).unwrap();
    assert_eq!(outcome, SubmitOutcome::Issued);
    let records = store_in(dir.path()).load().unwrap();
    assert_eq!(
        verify_receipts(&records, &witness_trust(), &ot, now(), now())
            .unwrap()
            .receipts,
        2
    );
}

#[test]
fn a_forked_chain_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(dir.path());
    let ot = operator_trust();
    submit(&store, &chain(&[1, 3], &heads(), &ot)).unwrap();
    // Same sequence 1, a different record count and head: the operator is presenting another history.
    let forked = chain(&[1, 2], &heads(), &ot);
    let err = submit(&store, &forked).unwrap_err();
    assert!(err.contains("fork"), "{err}");
}

#[test]
fn a_rolled_back_chain_and_a_replayed_older_chain_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(dir.path());
    let ot = operator_trust();
    submit(&store, &chain(&[1, 3, 5], &heads(), &ot)).unwrap();
    let rolled = chain(&[1, 3], &heads(), &ot);
    assert!(submit(&store, &rolled).unwrap_err().contains("rollback"));
    let replay = chain(&[1], &heads(), &ot);
    assert!(submit(&store, &replay).unwrap_err().contains("rollback"));
}

#[test]
fn a_chain_signed_by_a_key_the_witness_does_not_trust_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(dir.path());
    let rogue_trust = load_trust(&json!({"schema": "aigov.crypto_trust.v2", "issuers": [{"issuer_id": "ops", "keys": [key(&ROGUE_ED, &ROGUE_ML, &["ledger_checkpoint"])]}]})).unwrap();
    // Signed with the rogue key, which the witness's operator trust root does not contain.
    let rogue_signer = CheckpointSigner {
        issuer_id: "ops",
        signer: "rogue",
        created_at_utc: "2029-01-01T00:00:00Z",
        ed25519_seed: &ROGUE_ED,
        ml_dsa_65_seed: &ROGUE_ML,
        trust: &rogue_trust,
        now: at("2029-01-01T00:00:00Z"),
    };
    let snap = ChainSnapshot {
        record_count: 2,
        head_hash: "h2".into(),
        record_hashes: vec![],
    };
    let payload = build_payload("ledger-main", 0, None, &snap).unwrap();
    let envelope = sign_checkpoint(&payload, &rogue_signer).unwrap();
    let rogue = vec![Checkpoint { envelope, payload }];
    let err = submit(&store, &rogue).unwrap_err();
    assert!(err.contains("kid_mismatch"), "{err}");
}

#[test]
fn the_witness_key_cannot_sign_a_checkpoint_and_the_operator_key_cannot_sign_a_receipt() {
    let wt = witness_trust();
    let payload = build_payload(
        "ledger-main",
        0,
        None,
        &ChainSnapshot {
            record_count: 1,
            head_hash: "h1".into(),
            record_hashes: vec![],
        },
    )
    .unwrap();
    let as_operator = CheckpointSigner {
        issuer_id: "witness",
        signer: "x",
        created_at_utc: "2029-01-01T00:00:00Z",
        ed25519_seed: &W_ED,
        ml_dsa_65_seed: &W_ML,
        trust: &wt,
        now: at("2029-01-01T00:00:00Z"),
    };
    assert!(
        sign_checkpoint(&payload, &as_operator).is_err(),
        "the witness key is not an operator checkpoint key"
    );
    let ot = operator_trust();
    let op_as_witness = CheckpointSigner {
        issuer_id: "ops",
        signer: "x",
        created_at_utc: "2029-01-01T00:00:00Z",
        ed25519_seed: &OP_ED,
        ml_dsa_65_seed: &OP_ML,
        trust: &ot,
        now: at("2029-01-01T00:00:00Z"),
    };
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(dir.path());
    let cps = chain(&[1], &heads(), &ot);
    assert!(store
        .submit(
            &cps,
            &ot,
            &op_as_witness,
            ("w", "2030-01-01T00:00:00Z"),
            now(),
            now()
        )
        .is_err());
}

#[test]
fn a_crash_mid_write_loses_only_the_unacknowledged_line() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(dir.path());
    let ot = operator_trust();
    submit(&store, &chain(&[1], &heads(), &ot)).unwrap();
    submit(&store, &chain(&[1, 3], &heads(), &ot)).unwrap();
    let path = dir.path().join("receipts.jsonl");
    let mut f = OpenOptions::new().append(true).open(&path).unwrap();
    f.write_all(b"{\"anchor\":{\"envelope\":").unwrap(); // a torn write, never acknowledged
    drop(f);
    let reopened = store_in(dir.path());
    assert!(reopened.recovered_partial_line);
    assert_eq!(
        reopened.load().unwrap().len(),
        2,
        "the two acknowledged receipts survive"
    );
}

#[test]
fn a_corrupted_acknowledged_line_refuses_the_store() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(dir.path());
    let ot = operator_trust();
    submit(&store, &chain(&[1], &heads(), &ot)).unwrap();
    let path = dir.path().join("receipts.jsonl");
    let mut text = std::fs::read_to_string(&path).unwrap();
    text.insert_str(0, "not json\n");
    std::fs::write(&path, text).unwrap();
    assert!(store_in(dir.path()).load().unwrap_err().contains("line 1"));
}

#[test]
fn a_tampered_receipt_on_disk_is_refused_and_blocks_further_submissions() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(dir.path());
    let ot = operator_trust();
    submit(&store, &chain(&[1, 3], &heads(), &ot)).unwrap();
    let path = dir.path().join("receipts.jsonl");
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(
        &path,
        text.replacen("\"record_count\":3", "\"record_count\":2", 1),
    )
    .unwrap();
    let err = submit(&store_in(dir.path()), &chain(&[1, 3, 5], &heads(), &ot)).unwrap_err();
    assert!(err.contains("does not verify"), "{err}");
}

#[test]
fn stripping_a_signature_or_downgrading_the_profile_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(dir.path());
    let ot = operator_trust();
    submit(&store, &chain(&[2], &heads(), &ot)).unwrap();
    let records = store.load().unwrap();
    let mut stripped = records.clone();
    stripped[0].anchor.envelope["signatures"] =
        json!({"ed25519": stripped[0].anchor.envelope["signatures"]["ed25519"].clone()});
    assert!(verify_receipts(&stripped, &witness_trust(), &ot, now(), now()).is_err());
    let mut downgraded = records.clone();
    downgraded[0].anchor.envelope["profile"] = json!("classical-only");
    assert!(verify_receipts(&downgraded, &witness_trust(), &ot, now(), now()).is_err());
}

#[test]
fn the_gate_refuses_an_unwitnessed_checkpoint_and_accepts_a_witnessed_one() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(dir.path());
    let ot = operator_trust();
    let cps = chain(&[1, 3], &heads(), &ot);
    submit(&store, &cps[..1]).unwrap();
    let records = store.load().unwrap();
    require_witnessed(&records, &cps[0].payload).unwrap();
    let err = require_witnessed(&records, &cps[1].payload).unwrap_err();
    assert!(err.contains("fail closed"), "{err}");
}
