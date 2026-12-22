//! Hybrid-signed ledger checkpoints: a valid chain verifies, and truncation, rewrite, replay, reordering, fork,
//! tampering, key-validity and cross-purpose reuse are each refused with a specific error.
mod common;

use aigov_audit::audit_store::{
    chain_snapshot, encode_stored_record_line, genesis_hash, ChainSnapshot,
};
use aigov_audit::crypto_trust::{load_trust, public_keys_for_seeds, TrustStore};
use aigov_audit::ledger_checkpoint::{
    build_payload, check_no_fork, sign_checkpoint, verify_checkpoint_chain, Checkpoint,
    CheckpointSigner,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;

const ED: [u8; 32] = [0x51; 32];
const ML: [u8; 32] = [0x52; 32];

fn at(s: &str) -> DateTime<Utc> {
    s.parse().unwrap()
}

fn now() -> DateTime<Utc> {
    at("2030-01-01T00:00:00Z")
}

fn trust_doc(purposes: &[&str], active_from: &str, revoked_at: Option<&str>) -> Value {
    let (ed, ml) = public_keys_for_seeds(&ED, &ML).unwrap();
    json!({
        "schema": "aigov.crypto_trust.v2",
        "issuers": [{
            "issuer_id": "ck-issuer",
            "keys": [{
                "profile": "hybrid-v1",
                "ed25519_public_key_base64": STANDARD.encode(ed),
                "ml_dsa_65_public_key_base64": STANDARD.encode(ml),
                "purposes": purposes,
                "active_from_utc": active_from,
                "active_until_utc": null,
                "revoked_at_utc": revoked_at,
            }]
        }]
    })
}

fn store(purposes: &[&str]) -> TrustStore {
    load_trust(&trust_doc(purposes, "2020-01-01T00:00:00Z", None)).unwrap()
}

/// A ledger file of `n` records, each linked to the previous one exactly as the store writes them.
/// Returns the path and the record hashes in file order.
fn write_ledger(dir: &std::path::Path, n: usize, tag: &str) -> (PathBuf, Vec<String>) {
    let path = dir.join(format!("ledger-{tag}.jsonl"));
    let mut prev = genesis_hash().to_string();
    let mut lines = String::new();
    let mut hashes = Vec::new();
    for i in 0..n {
        let event = format!(r#"{{"event_id":"e{i}","run_id":"r-{tag}","n":{i}}}"#);
        let line = encode_stored_record_line(&prev, &event);
        let rec: Value = serde_json::from_str(&line).unwrap();
        prev = rec["record_hash"].as_str().unwrap().to_string();
        hashes.push(prev.clone());
        lines.push_str(&line);
        lines.push('\n');
    }
    fs::write(&path, lines).unwrap();
    (path, hashes)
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

/// Sign a chain of checkpoints committing to the given record counts, each linked to the one before.
fn chain(store: &TrustStore, ledger: &str, hashes: &[String], counts: &[usize]) -> Vec<Checkpoint> {
    let mut out: Vec<Checkpoint> = Vec::new();
    for (seq, count) in counts.iter().enumerate() {
        let prev = out.last().map(|c| c.payload.clone());
        let payload =
            build_payload(ledger, seq as u64, prev.as_ref(), &snapshot(hashes, *count)).unwrap();
        let envelope = sign_checkpoint(
            &payload,
            &CheckpointSigner {
                issuer_id: "ck-issuer",
                signer: "ledger-test",
                created_at_utc: "2029-12-31T00:00:00Z",
                ed25519_seed: &ED,
                ml_dsa_65_seed: &ML,
                trust: store,
                now: now(),
            },
        )
        .unwrap();
        out.push(Checkpoint { envelope, payload });
    }
    out
}

fn verify(path: &std::path::Path, cps: &[Checkpoint], store: &TrustStore) -> Result<(), String> {
    verify_checkpoint_chain(path.to_str().unwrap(), cps, store, now(), now()).map(|_| ())
}

fn tmp() -> tempfile::TempDir {
    tempfile::tempdir().unwrap()
}

#[test]
fn a_valid_chain_of_checkpoints_verifies_and_reports_the_ledger_state() {
    let dir = tmp();
    let (path, hashes) = write_ledger(dir.path(), 5, "ok");
    let s = store(&["ledger_checkpoint"]);
    let cps = chain(&s, "ledger-main", &hashes, &[2, 5]);
    let verdict = verify_checkpoint_chain(path.to_str().unwrap(), &cps, &s, now(), now()).unwrap();
    assert_eq!(verdict.checkpoints, 2);
    assert_eq!(verdict.last_record_count, 5);
    assert_eq!(verdict.ledger_record_count, 5);
    // The ledger has grown since the checkpoint was taken: that is fine, the committed prefix is still intact.
    let cps_old = chain(&s, "ledger-main", &hashes, &[3]);
    verify(&path, &cps_old, &s).unwrap();
}

#[test]
fn truncation_below_a_committed_count_is_refused() {
    let dir = tmp();
    let (_, hashes) = write_ledger(dir.path(), 5, "trunc");
    let s = store(&["ledger_checkpoint"]);
    let cps = chain(&s, "ledger-main", &hashes, &[5]);
    let (short, _) = write_ledger(dir.path(), 3, "trunc-short");
    let err = verify(&short, &cps, &s).unwrap_err();
    assert!(err.contains("truncation or rollback"), "{err}");
}

#[test]
fn rewriting_history_under_a_committed_head_is_refused() {
    let dir = tmp();
    let s = store(&["ledger_checkpoint"]);
    let (_, honest) = write_ledger(dir.path(), 4, "honest");
    let cps = chain(&s, "ledger-main", &honest, &[4]);
    // A rewrite that keeps the same length but changes an early event, then re-links the rest so the chain itself is valid.
    let mut prev = genesis_hash().to_string();
    let mut lines = String::new();
    for i in 0..4 {
        let event = if i == 1 {
            r#"{"event_id":"e1","run_id":"r-honest","n":999}"#.to_string()
        } else {
            format!(r#"{{"event_id":"e{i}","run_id":"r-honest","n":{i}}}"#)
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
    assert!(
        aigov_audit::audit_store::verify_chain(rewritten.to_str().unwrap()).is_ok(),
        "the rewritten chain is internally valid"
    );
    let err = verify(&rewritten, &cps, &s).unwrap_err();
    assert!(err.contains("rewrite"), "{err}");
}

#[test]
fn replay_and_reordering_are_refused() {
    let dir = tmp();
    let (path, hashes) = write_ledger(dir.path(), 4, "replay");
    let s = store(&["ledger_checkpoint"]);
    let cps = chain(&s, "ledger-main", &hashes, &[2, 4]);
    let reordered = vec![cps[1].clone(), cps[0].clone()];
    assert!(verify(&path, &reordered, &s)
        .unwrap_err()
        .contains("sequence"));
    let replayed = vec![cps[0].clone(), cps[0].clone()];
    assert!(verify(&path, &replayed, &s).is_err());
}

#[test]
fn a_record_count_that_goes_backwards_is_refused_even_when_linked() {
    let dir = tmp();
    let (path, hashes) = write_ledger(dir.path(), 4, "back");
    let s = store(&["ledger_checkpoint"]);
    let cps = chain(&s, "ledger-main", &hashes, &[4, 2]);
    let err = verify(&path, &cps, &s).unwrap_err();
    assert!(err.contains("went backwards"), "{err}");
}

#[test]
fn tampering_with_a_signed_payload_is_refused() {
    let dir = tmp();
    let (path, hashes) = write_ledger(dir.path(), 3, "tamper");
    let s = store(&["ledger_checkpoint"]);
    let mut cps = chain(&s, "ledger-main", &hashes, &[3]);
    cps[0].payload["record_count"] = json!(2);
    assert!(verify(&path, &cps, &s).is_err());
}

#[test]
fn two_chains_committing_differently_at_one_sequence_are_a_fork() {
    let dir = tmp();
    let (_, hashes) = write_ledger(dir.path(), 4, "fork");
    let s = store(&["ledger_checkpoint"]);
    let a = chain(&s, "ledger-main", &hashes, &[2]);
    let b = chain(&s, "ledger-main", &hashes, &[3]);
    assert!(check_no_fork(&a, &a).is_ok());
    let err = check_no_fork(&a, &b).unwrap_err();
    assert!(err.contains("fork"), "{err}");
}

#[test]
fn a_key_not_valid_at_the_verifier_key_time_is_refused() {
    let dir = tmp();
    let (path, hashes) = write_ledger(dir.path(), 2, "keytime");
    let s = store(&["ledger_checkpoint"]);
    let cps = chain(&s, "ledger-main", &hashes, &[2]);
    let too_early = verify_checkpoint_chain(
        path.to_str().unwrap(),
        &cps,
        &s,
        now(),
        at("2019-06-01T00:00:00Z"),
    );
    assert!(too_early.unwrap_err().contains("key_not_yet_active"));
}

#[test]
fn a_checkpoint_signed_for_another_purpose_is_not_accepted_as_a_checkpoint() {
    let dir = tmp();
    let (path, hashes) = write_ledger(dir.path(), 2, "purpose");
    let s = store(&["ledger_checkpoint", "policy_bundle"]);
    let mut cps = chain(&s, "ledger-main", &hashes, &[2]);
    cps[0].envelope["purpose"] = json!("policy_bundle");
    assert!(verify(&path, &cps, &s).is_err());
}

#[test]
fn signing_refuses_a_key_not_scoped_to_the_checkpoint_purpose() {
    let s = store(&["audit_export"]);
    let payload = build_payload("ledger-main", 0, None, &snapshot(&[], 0)).unwrap();
    let err = sign_checkpoint(
        &payload,
        &CheckpointSigner {
            issuer_id: "ck-issuer",
            signer: "ledger-test",
            created_at_utc: "2029-12-31T00:00:00Z",
            ed25519_seed: &ED,
            ml_dsa_65_seed: &ML,
            trust: &s,
            now: now(),
        },
    )
    .unwrap_err();
    assert!(err.contains("no_key_for_purpose"), "{err}");
}

#[test]
fn ledger_identifiers_must_be_printable_ascii_without_spaces() {
    assert!(build_payload("", 0, None, &snapshot(&[], 0)).is_err());
    assert!(build_payload("ledger main", 0, None, &snapshot(&[], 0)).is_err());
    assert!(build_payload("ledger\u{e9}", 0, None, &snapshot(&[], 0)).is_err());
    assert!(build_payload("ledger-main", 0, None, &snapshot(&[], 0)).is_ok());
}

#[test]
fn the_chain_snapshot_refuses_a_broken_ledger() {
    let dir = tmp();
    let (path, _) = write_ledger(dir.path(), 3, "broken");
    let text = fs::read_to_string(&path).unwrap();
    // The event JSON is stored as an escaped string, so the target is the escaped form.
    let broken = text.replacen(r#"\"n\":1"#, r#"\"n\":7"#, 1);
    assert_ne!(broken, text, "the corruption must change the ledger");
    fs::write(&path, broken).unwrap();
    assert!(chain_snapshot(path.to_str().unwrap()).is_err());
}
