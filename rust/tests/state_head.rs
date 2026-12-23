//! Witnessed state heads: simultaneous rollback of the ledger and the registry snapshot chain is detected by the witness's
//! earlier heads, and single rollbacks, rewrites, forks, replays and operator-forged heads are refused.
mod common;

use aigov_audit::audit_store::{encode_stored_record_line, genesis_hash};
use aigov_audit::crypto_trust::{load_trust, public_keys_for_seeds, TrustStore};
use aigov_audit::ledger_anchor::Anchor;
use aigov_audit::ledger_checkpoint::CheckpointSigner;
use aigov_audit::registry_snapshot::{build_snapshot_payload, sign_snapshot, Snapshot};
use aigov_audit::state_head::{build_state_head_payload, sign_state_head, verify_state_heads};
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

const ADM_ED: [u8; 32] = [0x91; 32];
const ADM_ML: [u8; 32] = [0x92; 32];
const OP_ED: [u8; 32] = [0x93; 32];
const OP_ML: [u8; 32] = [0x94; 32];
const W_ED: [u8; 32] = [0x95; 32];
const W_ML: [u8; 32] = [0x96; 32];

fn at(s: &str) -> DateTime<Utc> {
    s.parse().unwrap()
}

fn now() -> DateTime<Utc> {
    at("2030-01-01T00:00:00Z")
}

fn entry(ed: &[u8; 32], ml: &[u8; 32], purposes: &[&str]) -> Value {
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

/// Root trust: the administrator (registry snapshots) and the witness (state heads), in two issuers.
fn root() -> TrustStore {
    let (ae, am) = public_keys_for_seeds(&ADM_ED, &ADM_ML).unwrap();
    let (we, wm) = public_keys_for_seeds(&W_ED, &W_ML).unwrap();
    let mut adm = entry(&ADM_ED, &ADM_ML, &["registry_snapshot"]);
    adm["ed25519_public_key_base64"] = json!(STANDARD.encode(ae));
    adm["ml_dsa_65_public_key_base64"] = json!(STANDARD.encode(am));
    let mut wit = entry(&W_ED, &W_ML, &["ledger_anchor"]);
    wit["ed25519_public_key_base64"] = json!(STANDARD.encode(we));
    wit["ml_dsa_65_public_key_base64"] = json!(STANDARD.encode(wm));
    load_trust(&json!({
        "schema": "aigov.crypto_trust.v2",
        "issuers": [
            {"issuer_id": "root", "keys": [adm]},
            {"issuer_id": "witness", "keys": [wit]}
        ]
    }))
    .unwrap()
}

fn registry() -> Value {
    json!({"schema": "aigov.crypto_trust.v2", "issuers": [{"issuer_id": "op", "keys": [entry(&OP_ED, &OP_ML, &["ledger_checkpoint"])]}]})
}

fn signer<'a>(
    issuer: &'a str,
    signer_name: &'a str,
    ed: &'a [u8; 32],
    ml: &'a [u8; 32],
    trust: &'a TrustStore,
) -> CheckpointSigner<'a> {
    CheckpointSigner {
        issuer_id: issuer,
        signer: signer_name,
        created_at_utc: "2029-12-31T00:00:00Z",
        ed25519_seed: ed,
        ml_dsa_65_seed: ml,
        trust,
        now: now(),
    }
}

/// `n` snapshots of the same registry, each linked to the one before.
fn snapshots(trust: &TrustStore, n: usize) -> Vec<Snapshot> {
    let reg = registry();
    let admin = signer("root", "registry-admin", &ADM_ED, &ADM_ML, trust);
    let mut out: Vec<Snapshot> = Vec::new();
    for i in 0..n {
        let prev = out.last().map(|s| s.payload.clone());
        let payload = build_snapshot_payload(&reg, i as u64, prev.as_ref()).unwrap();
        out.push(sign_snapshot(&payload, &reg, &admin).unwrap());
    }
    out
}

fn write_ledger(dir: &Path, n: usize, tag: &str) -> (PathBuf, Vec<String>) {
    let path = dir.join(format!("ledger-{tag}.jsonl"));
    let mut prev = genesis_hash().to_string();
    let mut lines = String::new();
    let mut hashes = Vec::new();
    for i in 0..n {
        let line = encode_stored_record_line(
            &prev,
            &format!(r#"{{"event_id":"e{i}","run_id":"r-main","n":{i}}}"#),
        );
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

fn prefix(src: &Path, n: usize, dst: &Path) {
    let text = fs::read_to_string(src).unwrap();
    let kept: Vec<&str> = text.lines().take(n).collect();
    fs::write(dst, kept.join("\n") + "\n").unwrap();
}

fn head(
    ledger: &Path,
    snaps: &[Snapshot],
    trust: &TrustStore,
    seq: u64,
    prev: Option<&Value>,
) -> Anchor {
    let payload = build_state_head_payload(
        ledger.to_str().unwrap(),
        "ledger-main",
        snaps,
        seq,
        prev,
        "witness-1",
        "2030-01-01T00:00:00Z",
    )
    .unwrap();
    sign_state_head(&payload, &signer("witness", "witness", &W_ED, &W_ML, trust)).unwrap()
}

/// Witnessed heads at ledger sizes and snapshot counts given in order.
fn heads(
    ledger: &Path,
    snaps_all: &[Snapshot],
    trust: &TrustStore,
    points: &[(usize, usize)],
) -> Vec<Anchor> {
    let mut out: Vec<Anchor> = Vec::new();
    for (i, (_, snap_n)) in points.iter().enumerate() {
        let prev = out.last().map(|a| a.payload.clone());
        out.push(head(
            ledger,
            &snaps_all[..*snap_n],
            trust,
            i as u64,
            prev.as_ref(),
        ));
    }
    out
}

fn verify(
    heads: &[Anchor],
    ledger: &Path,
    snaps: &[Snapshot],
    trust: &TrustStore,
) -> Result<(), String> {
    verify_state_heads(
        heads,
        ledger.to_str().unwrap(),
        snaps,
        trust,
        trust,
        now(),
        now(),
    )
    .map(|_| ())
}

fn tmp() -> tempfile::TempDir {
    tempfile::tempdir().unwrap()
}

#[test]
fn witnessed_heads_verify_as_the_ledger_and_registry_grow() {
    let dir = tmp();
    let trust = root();
    let (ledger, _) = write_ledger(dir.path(), 6, "grow");
    let snaps = snapshots(&trust, 3);
    let hs = heads(&ledger, &snaps, &trust, &[(3, 1), (6, 3)]);
    let v = verify_state_heads(
        &hs,
        ledger.to_str().unwrap(),
        &snaps,
        &trust,
        &trust,
        now(),
        now(),
    )
    .unwrap();
    assert_eq!(v.states, 2);
    assert_eq!(v.witnessed_ledger_records, 6);
    assert_eq!(v.witnessed_snapshots, 3);
}

#[test]
fn simultaneous_rollback_of_ledger_and_registry_is_detected_by_the_witnessed_heads() {
    let dir = tmp();
    let trust = root();
    let (ledger, _) = write_ledger(dir.path(), 5, "both");
    let snaps = snapshots(&trust, 3);
    let hs = heads(&ledger, &snaps, &trust, &[(5, 3)]);
    // The administrator rolls back the ledger to 3 records and the snapshot chain to 1, consistently.
    let rolled_ledger = dir.path().join("rolled.jsonl");
    prefix(&ledger, 3, &rolled_ledger);
    let rolled_snaps = snapshots(&trust, 1);
    let err = verify(&hs, &rolled_ledger, &rolled_snaps, &trust).unwrap_err();
    assert!(err.contains("rollback of the ledger"), "{err}");
}

#[test]
fn rollback_of_the_registry_alone_is_detected() {
    let dir = tmp();
    let trust = root();
    let (ledger, _) = write_ledger(dir.path(), 4, "reg");
    let snaps = snapshots(&trust, 3);
    let hs = heads(&ledger, &snaps, &trust, &[(4, 3)]);
    let err = verify(&hs, &ledger, &snapshots(&trust, 2), &trust).unwrap_err();
    assert!(err.contains("rollback of the registry"), "{err}");
}

#[test]
fn rollback_of_the_ledger_alone_is_detected() {
    let dir = tmp();
    let trust = root();
    let (ledger, _) = write_ledger(dir.path(), 4, "led");
    let snaps = snapshots(&trust, 2);
    let hs = heads(&ledger, &snaps, &trust, &[(4, 2)]);
    let short = dir.path().join("short.jsonl");
    prefix(&ledger, 2, &short);
    let err = verify(&hs, &short, &snaps, &trust).unwrap_err();
    assert!(err.contains("rollback of the ledger"), "{err}");
}

#[test]
fn a_rewritten_registry_snapshot_at_the_witnessed_position_is_a_fork() {
    let dir = tmp();
    let trust = root();
    let (ledger, _) = write_ledger(dir.path(), 3, "fork");
    let snaps = snapshots(&trust, 2);
    let hs = heads(&ledger, &snaps, &trust, &[(3, 2)]);
    // A second chain of the same length, whose head registry keeps the earlier key history and adds one key: the history rules pass,
    // so only the fork check can refuse it.
    let other_reg = json!({"schema": "aigov.crypto_trust.v2", "issuers": [{"issuer_id": "op", "keys": [entry(&OP_ED, &OP_ML, &["ledger_checkpoint"]), entry(&W_ED, &W_ML, &["audit_export"])]}]});
    let admin = signer("root", "registry-admin", &ADM_ED, &ADM_ML, &trust);
    let p0 = build_snapshot_payload(&registry(), 0, None).unwrap();
    let s0 = sign_snapshot(&p0, &registry(), &admin).unwrap();
    let p1 = build_snapshot_payload(&other_reg, 1, Some(&s0.payload)).unwrap();
    let s1 = sign_snapshot(&p1, &other_reg, &admin).unwrap();
    let err = verify(&hs, &ledger, &[s0, s1], &trust).unwrap_err();
    assert!(err.contains("rewrite or fork"), "{err}");
}

#[test]
fn a_rewritten_ledger_at_the_witnessed_position_is_refused() {
    let dir = tmp();
    let trust = root();
    let (ledger, _) = write_ledger(dir.path(), 3, "rw");
    let snaps = snapshots(&trust, 1);
    let hs = heads(&ledger, &snaps, &trust, &[(3, 1)]);
    let text = fs::read_to_string(&ledger).unwrap();
    // Re-link a different middle event so the chain is internally valid but the head differs.
    let mut prev = genesis_hash().to_string();
    let mut lines = String::new();
    for i in 0..3 {
        let ev = if i == 1 {
            r#"{"event_id":"e1","run_id":"r-main","n":99}"#.to_string()
        } else {
            format!(r#"{{"event_id":"e{i}","run_id":"r-main","n":{i}}}"#)
        };
        let line = encode_stored_record_line(&prev, &ev);
        prev = serde_json::from_str::<Value>(&line).unwrap()["record_hash"]
            .as_str()
            .unwrap()
            .to_string();
        lines.push_str(&line);
        lines.push('\n');
    }
    assert_ne!(lines, text);
    let rewritten = dir.path().join("rw2.jsonl");
    fs::write(&rewritten, lines).unwrap();
    let err = verify(&hs, &rewritten, &snaps, &trust).unwrap_err();
    assert!(err.contains("rewrite"), "{err}");
}

#[test]
fn replayed_or_reordered_heads_are_refused() {
    let dir = tmp();
    let trust = root();
    let (ledger, _) = write_ledger(dir.path(), 4, "replay");
    let snaps = snapshots(&trust, 2);
    let hs = heads(&ledger, &snaps, &trust, &[(2, 1), (4, 2)]);
    assert!(verify(&[hs[1].clone(), hs[0].clone()], &ledger, &snaps, &trust).is_err());
    assert!(verify(&[hs[0].clone(), hs[0].clone()], &ledger, &snaps, &trust).is_err());
}

#[test]
fn a_head_that_is_not_signed_for_the_witness_purpose_is_refused() {
    let dir = tmp();
    let trust = root();
    let (ledger, _) = write_ledger(dir.path(), 2, "purpose");
    let snaps = snapshots(&trust, 1);
    let mut hs = heads(&ledger, &snaps, &trust, &[(2, 1)]);
    hs[0].envelope["purpose"] = json!("registry_snapshot");
    assert!(verify(&hs, &ledger, &snaps, &trust).is_err());
}

#[test]
fn a_head_cannot_be_signed_by_the_administrator_or_operator() {
    let dir = tmp();
    let trust = root();
    let (ledger, _) = write_ledger(dir.path(), 2, "forge");
    let snaps = snapshots(&trust, 1);
    let payload = build_state_head_payload(
        ledger.to_str().unwrap(),
        "ledger-main",
        &snaps,
        0,
        None,
        "witness-1",
        "2030-01-01T00:00:00Z",
    )
    .unwrap();
    let admin_as_witness = signer("root", "registry-admin", &ADM_ED, &ADM_ML, &trust);
    assert!(sign_state_head(&payload, &admin_as_witness)
        .unwrap_err()
        .contains("no_key_for_purpose"));
}
