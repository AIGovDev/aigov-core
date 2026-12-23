//! Backward-compatible migration: an existing ledger keeps its bytes, gets a verifiable genesis checkpoint, can keep
//! growing, and legacy evidence can be referenced by its exact bytes without re-signing.
mod common;

use aigov_audit::audit_store::{encode_stored_record_line, genesis_hash, ChainSnapshot};
use aigov_audit::checkpoint_migration::migrate_ledger;
use aigov_audit::crypto_trust::{load_trust, payload_digest, public_keys_for_seeds, TrustStore};
use aigov_audit::evidence_manifest::{build_manifest_payload, sign_manifest, verify_manifest};
use aigov_audit::ledger_checkpoint::{
    build_payload, sign_checkpoint, verify_checkpoint_chain, Checkpoint, CheckpointSigner,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

const OP_ED: [u8; 32] = [0xc1; 32];
const OP_ML: [u8; 32] = [0xc2; 32];
const M_ED: [u8; 32] = [0xc3; 32];
const M_ML: [u8; 32] = [0xc4; 32];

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

fn trust() -> TrustStore {
    load_trust(
        &json!({"schema": "aigov.crypto_trust.v2", "issuers": [{"issuer_id": "ops", "keys": [
            key(&OP_ED, &OP_ML, &["ledger_checkpoint"]),
            key(&M_ED, &M_ML, &["evidence_manifest"]),
        ]}]}),
    )
    .unwrap()
}

fn operator(t: &TrustStore) -> CheckpointSigner<'_> {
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

/// An existing ledger, written before any checkpoint exists, with `n` records.
fn legacy_ledger(dir: &Path, n: usize) -> (PathBuf, Vec<String>) {
    let path = dir.join("legacy.jsonl");
    let mut prev = genesis_hash().to_string();
    let mut lines = String::new();
    let mut hashes = Vec::new();
    for i in 0..n {
        let line = encode_stored_record_line(
            &prev,
            &format!(r#"{{"event_id":"e{i}","run_id":"legacy","n":{i}}}"#),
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

fn file_sha256(p: &Path) -> String {
    let mut h = Sha256::new();
    h.update(fs::read(p).unwrap());
    hex::encode(h.finalize())
}

fn append(path: &Path, prev_head: &str, n: usize) -> String {
    let mut prev = prev_head.to_string();
    let mut text = fs::read_to_string(path).unwrap();
    for i in 0..n {
        let line = encode_stored_record_line(
            &prev,
            &format!(
                r#"{{"event_id":"new{i}","run_id":"legacy","n":{}}}"#,
                100 + i
            ),
        );
        prev = serde_json::from_str::<Value>(&line).unwrap()["record_hash"]
            .as_str()
            .unwrap()
            .to_string();
        text.push_str(&line);
        text.push('\n');
    }
    fs::write(path, text).unwrap();
    prev
}

fn tmp() -> tempfile::TempDir {
    tempfile::tempdir().unwrap()
}

#[test]
fn migration_leaves_the_ledger_bytes_unchanged_and_writes_a_verifiable_genesis_checkpoint() {
    let dir = tmp();
    let t = trust();
    let (ledger, hashes) = legacy_ledger(dir.path(), 4);
    let before = file_sha256(&ledger);
    let (cp, report) = migrate_ledger(
        ledger.to_str().unwrap(),
        "ledger-main",
        &[],
        &operator(&t),
        now(),
    )
    .unwrap();
    assert_eq!(
        file_sha256(&ledger),
        before,
        "migration must not change the ledger"
    );
    assert_eq!(report.genesis_record_count, 4);
    assert_eq!(report.genesis_chain_head, hashes[3]);
    verify_checkpoint_chain(
        ledger.to_str().unwrap(),
        std::slice::from_ref(&cp),
        &t,
        now(),
        now(),
    )
    .unwrap();
}

#[test]
fn the_ledger_keeps_growing_and_the_genesis_checkpoint_still_covers_its_prefix() {
    let dir = tmp();
    let t = trust();
    let (ledger, hashes) = legacy_ledger(dir.path(), 3);
    let (genesis, _) = migrate_ledger(
        ledger.to_str().unwrap(),
        "ledger-main",
        &[],
        &operator(&t),
        now(),
    )
    .unwrap();
    let new_head = append(&ledger, &hashes[2], 2);
    verify_checkpoint_chain(
        ledger.to_str().unwrap(),
        std::slice::from_ref(&genesis),
        &t,
        now(),
        now(),
    )
    .unwrap();
    // A later checkpoint extends the chain from the genesis checkpoint.
    let snap = ChainSnapshot {
        record_count: 5,
        head_hash: new_head,
        record_hashes: {
            let mut v = hashes.clone();
            let text = fs::read_to_string(&ledger).unwrap();
            for line in text.lines().skip(3) {
                v.push(
                    serde_json::from_str::<Value>(line).unwrap()["record_hash"]
                        .as_str()
                        .unwrap()
                        .to_string(),
                );
            }
            v
        },
    };
    let payload = build_payload("ledger-main", 1, Some(&genesis.payload), &snap).unwrap();
    let env = sign_checkpoint(&payload, &operator(&t)).unwrap();
    let chain = vec![
        genesis.clone(),
        Checkpoint {
            envelope: env,
            payload,
        },
    ];
    verify_checkpoint_chain(ledger.to_str().unwrap(), &chain, &t, now(), now()).unwrap();
}

#[test]
fn a_second_migration_is_refused_when_a_chain_already_exists() {
    let dir = tmp();
    let t = trust();
    let (ledger, _) = legacy_ledger(dir.path(), 2);
    let (genesis, _) = migrate_ledger(
        ledger.to_str().unwrap(),
        "ledger-main",
        &[],
        &operator(&t),
        now(),
    )
    .unwrap();
    let err = migrate_ledger(
        ledger.to_str().unwrap(),
        "ledger-main",
        std::slice::from_ref(&genesis),
        &operator(&t),
        now(),
    )
    .unwrap_err();
    assert!(err.contains("already exists"), "{err}");
}

#[test]
fn a_corrupted_ledger_is_refused_before_any_checkpoint_is_written() {
    let dir = tmp();
    let t = trust();
    let (ledger, _) = legacy_ledger(dir.path(), 3);
    let text = fs::read_to_string(&ledger).unwrap();
    // The event JSON is stored as an escaped string, so the target is the escaped form.
    let corrupted = text.replacen(r#"\"n\":1"#, r#"\"n\":9"#, 1);
    assert_ne!(corrupted, text, "the corruption must change the ledger");
    fs::write(&ledger, corrupted).unwrap();
    assert!(migrate_ledger(
        ledger.to_str().unwrap(),
        "ledger-main",
        &[],
        &operator(&t),
        now()
    )
    .is_err());
}

#[test]
fn an_empty_legacy_ledger_migrates_to_a_genesis_checkpoint_at_count_zero() {
    let dir = tmp();
    let t = trust();
    let (ledger, _) = legacy_ledger(dir.path(), 0);
    let (cp, report) = migrate_ledger(
        ledger.to_str().unwrap(),
        "ledger-main",
        &[],
        &operator(&t),
        now(),
    )
    .unwrap();
    assert_eq!(report.genesis_record_count, 0);
    verify_checkpoint_chain(
        ledger.to_str().unwrap(),
        std::slice::from_ref(&cp),
        &t,
        now(),
        now(),
    )
    .unwrap();
}

#[test]
fn legacy_evidence_is_referenced_by_its_exact_bytes_without_re_signing() {
    let dir = tmp();
    let t = trust();
    let (ledger, _) = legacy_ledger(dir.path(), 2);
    let (genesis, _) = migrate_ledger(
        ledger.to_str().unwrap(),
        "ledger-main",
        &[],
        &operator(&t),
        now(),
    )
    .unwrap();
    // An existing hybrid audit export is evidence; its bytes are hashed, not re-signed.
    let legacy_export = b"{\"legacy_export\":true,\"signature\":\"existing\"}".as_slice();
    let evidence: [(&str, &[u8]); 1] = [("legacy-export.json", legacy_export)];
    let payload = build_manifest_payload("manifest-legacy", &evidence, &[], &genesis, &[]).unwrap();
    let signed = sign_manifest(
        &payload,
        &CheckpointSigner {
            issuer_id: "ops",
            signer: "manifest-signer",
            created_at_utc: "2029-01-01T00:00:00Z",
            ed25519_seed: &M_ED,
            ml_dsa_65_seed: &M_ML,
            trust: &t,
            now: at("2029-01-01T00:00:00Z"),
        },
    )
    .unwrap();
    verify_manifest(
        &signed,
        &evidence,
        std::slice::from_ref(&genesis),
        &[],
        &t,
        &t,
        now(),
        now(),
    )
    .unwrap();
    let altered: [(&str, &[u8]); 1] = [(
        "legacy-export.json",
        b"{\"legacy_export\":false}".as_slice(),
    )];
    assert!(verify_manifest(
        &signed,
        &altered,
        std::slice::from_ref(&genesis),
        &[],
        &t,
        &t,
        now(),
        now()
    )
    .is_err());
    // The export's own digest is recorded, so the reference is checkable by anyone holding the bytes.
    assert_eq!(
        signed.payload["evidence"][0]["sha256"].as_str().unwrap(),
        hex::encode(Sha256::digest(legacy_export))
    );
    let _ = payload_digest(&signed.payload).unwrap();
}
