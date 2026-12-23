//! Independent checkpoint anchoring. A witness key (scoped to `ledger_anchor`) anchors checkpoints signed by an operator
//! key (scoped to `ledger_checkpoint`). The tests cover the simultaneous rollback the anchor exists to detect, plus
//! truncation, rewrite, tampering, key separation, key validity, the witness log, and canonical witness inputs.
mod common;

use aigov_audit::audit_store::{encode_stored_record_line, genesis_hash, ChainSnapshot};
use aigov_audit::crypto_trust::{load_trust, public_keys_for_seeds, TrustStore};
use aigov_audit::ledger_anchor::{
    append_anchor, build_anchor_payload, check_witness_log_extends, read_anchor_log, sign_anchor,
    verify_anchor_chain, Anchor,
};
use aigov_audit::ledger_checkpoint::{
    build_payload, sign_checkpoint, verify_checkpoint_chain, Checkpoint, CheckpointSigner,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

const OP_ED: [u8; 32] = [0x61; 32];
const OP_ML: [u8; 32] = [0x62; 32];
const W_ED: [u8; 32] = [0x71; 32];
const W_ML: [u8; 32] = [0x72; 32];

fn at(s: &str) -> DateTime<Utc> {
    s.parse().unwrap()
}

fn now() -> DateTime<Utc> {
    at("2030-01-01T00:00:00Z")
}

/// One issuer with two keys: the operator (checkpoints only) and the witness (anchors only).
fn store() -> TrustStore {
    let (oe, om) = public_keys_for_seeds(&OP_ED, &OP_ML).unwrap();
    let (we, wm) = public_keys_for_seeds(&W_ED, &W_ML).unwrap();
    load_trust(&json!({
        "schema": "aigov.crypto_trust.v2",
        "issuers": [{
            "issuer_id": "ck-issuer",
            "keys": [
                {
                    "profile": "hybrid-v1",
                    "ed25519_public_key_base64": STANDARD.encode(oe),
                    "ml_dsa_65_public_key_base64": STANDARD.encode(om),
                    "purposes": ["ledger_checkpoint"],
                    "active_from_utc": "2020-01-01T00:00:00Z",
                    "active_until_utc": null,
                    "revoked_at_utc": null
                },
                {
                    "profile": "hybrid-v1",
                    "ed25519_public_key_base64": STANDARD.encode(we),
                    "ml_dsa_65_public_key_base64": STANDARD.encode(wm),
                    "purposes": ["ledger_anchor"],
                    "active_from_utc": "2020-01-01T00:00:00Z",
                    "active_until_utc": null,
                    "revoked_at_utc": null
                }
            ]
        }]
    }))
    .unwrap()
}

fn operator() -> CheckpointSigner<'static> {
    // Leak-free: the seeds are constants and the store is rebuilt per call, so the borrows stay valid for the test.
    CheckpointSigner {
        issuer_id: "ck-issuer",
        signer: "operator",
        created_at_utc: "2029-12-31T00:00:00Z",
        ed25519_seed: &OP_ED,
        ml_dsa_65_seed: &OP_ML,
        trust: Box::leak(Box::new(store())),
        now: now(),
    }
}

fn witness<'a>(trust: &'a TrustStore) -> CheckpointSigner<'a> {
    CheckpointSigner {
        issuer_id: "ck-issuer",
        signer: "witness",
        created_at_utc: "2029-12-31T00:00:00Z",
        ed25519_seed: &W_ED,
        ml_dsa_65_seed: &W_ML,
        trust,
        now: now(),
    }
}

/// A ledger of `n` records, each linked as the store writes them. Returns the path and the record hashes.
fn write_ledger(dir: &Path, n: usize, tag: &str) -> (PathBuf, Vec<String>) {
    let path = dir.join(format!("ledger-{tag}.jsonl"));
    let mut prev = genesis_hash().to_string();
    let mut lines = String::new();
    let mut hashes = Vec::new();
    for i in 0..n {
        let event = format!(r#"{{"event_id":"e{i}","run_id":"r-main","n":{i}}}"#);
        let line = encode_stored_record_line(&prev, &event);
        prev = serde_json::from_str::<Value>(&line).unwrap()["record_hash"]
            .as_str()
            .unwrap()
            .to_string();
        hashes.push(prev.clone());
        lines.push_str(&line);
        lines.push('\n');
    }
    fs::write(&path, lines).unwrap();
    (path, hashes)
}

/// The first `n` lines of `src`, written to `dst`: a genuine prefix of the same ledger.
fn write_prefix(src: &Path, n: usize, dst: &Path) {
    let text = fs::read_to_string(src).unwrap();
    let kept: Vec<&str> = text.lines().take(n).collect();
    fs::write(dst, kept.join("\n") + "\n").unwrap();
}

fn snapshot(hashes: &[String], count: usize) -> ChainSnapshot {
    ChainSnapshot {
        record_count: count as u64,
        head_hash: if count == 0 {
            genesis_hash().to_string()
        } else {
            hashes[count - 1].clone()
        },
        record_hashes: hashes[..count].to_vec(),
    }
}

fn checkpoints(hashes: &[String], counts: &[usize]) -> Vec<Checkpoint> {
    let op = operator();
    let mut out: Vec<Checkpoint> = Vec::new();
    for (seq, count) in counts.iter().enumerate() {
        let prev = out.last().map(|c| c.payload.clone());
        let payload = build_payload(
            "ledger-main",
            seq as u64,
            prev.as_ref(),
            &snapshot(hashes, *count),
        )
        .unwrap();
        let envelope = sign_checkpoint(&payload, &op).unwrap();
        out.push(Checkpoint { envelope, payload });
    }
    out
}

/// Anchor each checkpoint in order, returning the anchor chain.
fn anchors_for(trust: &TrustStore, cps: &[Checkpoint]) -> Vec<Anchor> {
    let w = witness(trust);
    let mut out: Vec<Anchor> = Vec::new();
    for (i, cp) in cps.iter().enumerate() {
        let prev = out.last().map(|a| a.payload.clone());
        let payload = build_anchor_payload(
            cp,
            i as u64,
            prev.as_ref(),
            "witness-1",
            "2030-01-01T00:00:00Z",
        )
        .unwrap();
        out.push(sign_anchor(&payload, &w).unwrap());
    }
    out
}

fn tmp() -> tempfile::TempDir {
    tempfile::tempdir().unwrap()
}

#[test]
fn anchors_verify_against_a_ledger_that_has_grown() {
    let dir = tmp();
    let s = store();
    let (path, hashes) = write_ledger(dir.path(), 6, "grown");
    let cps = checkpoints(&hashes, &[2, 4]);
    verify_checkpoint_chain(path.to_str().unwrap(), &cps, &s, now(), now()).unwrap();
    let anchors = anchors_for(&s, &cps);
    let v =
        verify_anchor_chain(path.to_str().unwrap(), &anchors, &cps, &s, &s, now(), now()).unwrap();
    assert_eq!(v.anchors, 2);
    assert_eq!(v.anchored_record_count, 4);
    assert_eq!(v.ledger_record_count, 6);
}

#[test]
fn simultaneous_rollback_of_ledger_and_checkpoints_is_refused_by_the_witness_anchor() {
    let dir = tmp();
    let s = store();
    let (path, hashes) = write_ledger(dir.path(), 5, "rb");
    let cps = checkpoints(&hashes, &[5]);
    let anchors = anchors_for(&s, &cps);
    // The administrator rolls the ledger back to 3 records and re-signs a checkpoint chain that is internally consistent.
    let rolled = dir.path().join("ledger-rolled.jsonl");
    write_prefix(&path, 3, &rolled);
    let rolled_cps = checkpoints(&hashes, &[3]);
    verify_checkpoint_chain(rolled.to_str().unwrap(), &rolled_cps, &s, now(), now())
        .expect("the rolled-back checkpoint chain is self-consistent");
    let err = verify_anchor_chain(
        rolled.to_str().unwrap(),
        &anchors,
        &rolled_cps,
        &s,
        &s,
        now(),
        now(),
    )
    .unwrap_err();
    assert!(err.contains("anchored checkpoint is missing"), "{err}");
}

#[test]
fn truncating_the_ledger_under_an_intact_checkpoint_chain_is_refused() {
    let dir = tmp();
    let s = store();
    let (path, hashes) = write_ledger(dir.path(), 5, "trunc");
    let cps = checkpoints(&hashes, &[5]);
    let anchors = anchors_for(&s, &cps);
    let short = dir.path().join("ledger-short.jsonl");
    write_prefix(&path, 3, &short);
    let err = verify_anchor_chain(
        short.to_str().unwrap(),
        &anchors,
        &cps,
        &s,
        &s,
        now(),
        now(),
    )
    .unwrap_err();
    assert!(err.contains("truncation or rollback"), "{err}");
}

#[test]
fn rewriting_the_anchored_head_is_refused() {
    let dir = tmp();
    let s = store();
    let (_, hashes) = write_ledger(dir.path(), 4, "rw");
    let cps = checkpoints(&hashes, &[4]);
    let anchors = anchors_for(&s, &cps);
    // Same length, one event changed, the chain re-linked so it is internally valid.
    let mut prev = genesis_hash().to_string();
    let mut lines = String::new();
    for i in 0..4 {
        let event = if i == 2 {
            r#"{"event_id":"e2","run_id":"r-main","n":777}"#.to_string()
        } else {
            format!(r#"{{"event_id":"e{i}","run_id":"r-main","n":{i}}}"#)
        };
        let line = encode_stored_record_line(&prev, &event);
        prev = serde_json::from_str::<Value>(&line).unwrap()["record_hash"]
            .as_str()
            .unwrap()
            .to_string();
        lines.push_str(&line);
        lines.push('\n');
    }
    let rewritten = dir.path().join("ledger-rewritten.jsonl");
    fs::write(&rewritten, lines).unwrap();
    let err = verify_anchor_chain(
        rewritten.to_str().unwrap(),
        &anchors,
        &cps,
        &s,
        &s,
        now(),
        now(),
    )
    .unwrap_err();
    assert!(err.contains("rewrite"), "{err}");
}

#[test]
fn a_tampered_anchor_payload_is_refused() {
    let dir = tmp();
    let s = store();
    let (path, hashes) = write_ledger(dir.path(), 3, "tamper");
    let cps = checkpoints(&hashes, &[3]);
    let mut anchors = anchors_for(&s, &cps);
    anchors[0].payload["record_count"] = json!(1);
    assert!(
        verify_anchor_chain(path.to_str().unwrap(), &anchors, &cps, &s, &s, now(), now()).is_err()
    );
}

#[test]
fn an_operator_key_cannot_sign_an_anchor() {
    let dir = tmp();
    let s = store();
    let (_, hashes) = write_ledger(dir.path(), 2, "sep");
    let cps = checkpoints(&hashes, &[2]);
    let payload =
        build_anchor_payload(&cps[0], 0, None, "witness-1", "2030-01-01T00:00:00Z").unwrap();
    let op_as_witness = CheckpointSigner {
        issuer_id: "ck-issuer",
        signer: "operator",
        created_at_utc: "2029-12-31T00:00:00Z",
        ed25519_seed: &OP_ED,
        ml_dsa_65_seed: &OP_ML,
        trust: &s,
        now: now(),
    };
    let err = sign_anchor(&payload, &op_as_witness).unwrap_err();
    assert!(err.contains("no_key_for_purpose"), "{err}");
}

#[test]
fn a_witness_key_not_yet_active_at_the_key_time_is_refused() {
    let dir = tmp();
    let s = store();
    let (path, hashes) = write_ledger(dir.path(), 2, "keytime");
    let cps = checkpoints(&hashes, &[2]);
    let anchors = anchors_for(&s, &cps);
    let err = verify_anchor_chain(
        path.to_str().unwrap(),
        &anchors,
        &cps,
        &s,
        &s,
        now(),
        at("2019-06-01T00:00:00Z"),
    )
    .unwrap_err();
    assert!(err.contains("key_not_yet_active"), "{err}");
}

#[test]
fn witness_inputs_are_canonical() {
    let dir = tmp();
    let (_, hashes) = write_ledger(dir.path(), 1, "inputs");
    let cps = checkpoints(&hashes, &[1]);
    for bad in [
        "2030-01-01T00:00:00z",
        "2030-01-01T00:00:00+00:00",
        "2030-01-01T23:59:60Z",
        "2030-01-01 00:00:00Z",
    ] {
        assert!(
            build_anchor_payload(&cps[0], 0, None, "witness-1", bad).is_err(),
            "{bad}"
        );
    }
    assert!(build_anchor_payload(&cps[0], 0, None, "witness 1", "2030-01-01T00:00:00Z").is_err());
    assert!(build_anchor_payload(&cps[0], 0, None, "witness-1", "2030-01-01T00:00:00Z").is_ok());
}

#[test]
fn the_witness_log_extends_exactly_and_refuses_forks_and_shrinks() {
    let dir = tmp();
    let s = store();
    let (_, hashes) = write_ledger(dir.path(), 4, "log");
    let cps = checkpoints(&hashes, &[1, 2, 4]);
    let anchors = anchors_for(&s, &cps);
    let log = dir.path().join("witness.jsonl");
    assert!(
        read_anchor_log(&log).unwrap().is_empty(),
        "missing log is empty"
    );
    append_anchor(&log, &anchors[0]).unwrap();
    append_anchor(&log, &anchors[1]).unwrap();
    // An anchor that does not extend the end is refused.
    assert!(append_anchor(&log, &anchors[0]).is_err());
    let read = read_anchor_log(&log).unwrap();
    assert_eq!(read, anchors[..2].to_vec());
    append_anchor(&log, &anchors[2]).unwrap();
    let full = read_anchor_log(&log).unwrap();

    // A verifier that saw two anchors ending in anchor[1] accepts the longer log...
    let head1 = aigov_audit::crypto_trust::payload_digest(&anchors[1].payload).unwrap();
    check_witness_log_extends(2, &head1, &full).unwrap();
    // ...refuses a shorter log (rollback of the witness log)...
    let shrunk = &full[..1];
    assert!(check_witness_log_extends(2, &head1, shrunk)
        .unwrap_err()
        .contains("shrank"));
    // ...and refuses a log that diverges at the same place (fork or rewrite).
    let other_cps = checkpoints(&hashes, &[1, 3]);
    let other = anchors_for(&s, &other_cps);
    let forked = vec![full[0].clone(), other[1].clone()];
    assert!(check_witness_log_extends(2, &head1, &forked)
        .unwrap_err()
        .contains("diverges"));
}
