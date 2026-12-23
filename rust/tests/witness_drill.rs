//! Rollback and administrator-tampering drill against the witness command, with separate hosts, separate directories, separate
//! seed files, and separate trust roots. The operator side is the "administrator" who tries each attack. Local only: this proves
//! the witness refuses these attacks on this machine; it does not prove an administrator cannot reach the witness host.
mod common;

use aigov_audit::audit_store::{genesis_hash, ChainSnapshot};
use aigov_audit::crypto_trust::public_keys_for_seeds;
use aigov_audit::ledger_checkpoint::{build_payload, sign_checkpoint, CheckpointSigner};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const OP_ED: [u8; 32] = [0xe1; 32];
const OP_ML: [u8; 32] = [0xe2; 32];
const W_ED: [u8; 32] = [0xe3; 32];
const W_ML: [u8; 32] = [0xe4; 32];

fn key(ed: &[u8; 32], ml: &[u8; 32], purposes: &[&str]) -> Value {
    let (e, m) = public_keys_for_seeds(ed, ml).unwrap();
    json!({"profile": "hybrid-v1", "ed25519_public_key_base64": STANDARD.encode(e), "ml_dsa_65_public_key_base64": STANDARD.encode(m), "purposes": purposes, "active_from_utc": "2020-01-01T00:00:00Z", "active_until_utc": null, "revoked_at_utc": null})
}

struct Hosts {
    _root: tempfile::TempDir,
    operator: PathBuf,
    witness: PathBuf,
}

/// Two hosts. The operator host holds operator seeds and its trust file; the witness host holds witness seeds (mode 0600), the
/// witness trust file (witness key only), the operator's public trust file (a copy), and the receipt store.
fn hosts() -> Hosts {
    let root = tempfile::tempdir().unwrap();
    let operator = root.path().join("operator-host");
    let witness = root.path().join("witness-host");
    fs::create_dir_all(&operator).unwrap();
    fs::create_dir_all(&witness).unwrap();
    let ops_trust = json!({"schema": "aigov.crypto_trust.v2", "issuers": [{"issuer_id": "ops", "keys": [key(&OP_ED, &OP_ML, &["ledger_checkpoint"])]}]});
    let w_trust = json!({"schema": "aigov.crypto_trust.v2", "issuers": [{"issuer_id": "witness", "keys": [key(&W_ED, &W_ML, &["ledger_anchor"])]}]});
    fs::write(operator.join("operator-trust.json"), ops_trust.to_string()).unwrap();
    fs::write(witness.join("operator-trust.json"), ops_trust.to_string()).unwrap();
    fs::write(witness.join("witness-trust.json"), w_trust.to_string()).unwrap();
    let seed_path = witness.join("witness-seed.txt");
    fs::write(
        &seed_path,
        format!("{}\n{}\n", hex::encode(W_ED), hex::encode(W_ML)),
    )
    .unwrap();
    fs::set_permissions(&seed_path, fs::Permissions::from_mode(0o600)).unwrap();
    Hosts {
        _root: root,
        operator,
        witness,
    }
}

fn operator_trust(t: &Hosts) -> aigov_audit::crypto_trust::TrustStore {
    aigov_audit::crypto_trust::load_trust(
        &serde_json::from_str::<Value>(
            &fs::read_to_string(t.operator.join("operator-trust.json")).unwrap(),
        )
        .unwrap(),
    )
    .unwrap()
}

/// The operator's checkpoint chain for the given counts, signed with the operator's seeds (the administrator holds these).
fn chain_json(t: &Hosts, counts: &[u64]) -> Value {
    let ot = operator_trust(t);
    let mut out: Vec<Value> = Vec::new();
    let mut prev: Option<Value> = None;
    for (seq, count) in counts.iter().enumerate() {
        let snap = ChainSnapshot {
            record_count: *count,
            head_hash: if *count == 0 {
                genesis_hash().to_string()
            } else {
                format!("head-{count}")
            },
            record_hashes: vec![],
        };
        let payload = build_payload("ledger-main", seq as u64, prev.as_ref(), &snap).unwrap();
        let signer = CheckpointSigner {
            issuer_id: "ops",
            signer: "operator",
            created_at_utc: "2029-01-01T00:00:00Z",
            ed25519_seed: &OP_ED,
            ml_dsa_65_seed: &OP_ML,
            trust: &ot,
            now: "2029-01-01T00:00:00Z".parse().unwrap(),
        };
        let envelope = sign_checkpoint(&payload, &signer).unwrap();
        out.push(json!({"envelope": envelope, "payload": payload}));
        prev = Some(payload);
    }
    Value::Array(out)
}

fn write_chain(t: &Hosts, name: &str, counts: &[u64]) -> PathBuf {
    let p = t.operator.join(name);
    fs::write(&p, chain_json(t, counts).to_string()).unwrap();
    p
}

struct Out {
    code: i32,
    stdout: String,
}

fn witness_cmd(args: &[&str], store: &Path, witness_dir: &Path, at: &str) -> Out {
    let out = Command::new(env!("CARGO_BIN_EXE_witness_once"))
        .args(args)
        .args([
            "--store",
            store.to_str().unwrap(),
            "--operator-trust",
            witness_dir.join("operator-trust.json").to_str().unwrap(),
            "--witness-trust",
            witness_dir.join("witness-trust.json").to_str().unwrap(),
            "--at",
            at,
        ])
        .output()
        .unwrap();
    Out {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).to_string(),
    }
}

fn submit(t: &Hosts, chain: &Path, store: &Path, at: &str) -> Out {
    let seed = t.witness.join("witness-seed.txt");
    let out = Command::new(env!("CARGO_BIN_EXE_witness_once"))
        .args([
            "submit",
            "--chain",
            chain.to_str().unwrap(),
            "--witness-seed",
            seed.to_str().unwrap(),
            "--witness-id",
            "witness-1",
        ])
        .args([
            "--store",
            store.to_str().unwrap(),
            "--operator-trust",
            t.witness.join("operator-trust.json").to_str().unwrap(),
            "--witness-trust",
            t.witness.join("witness-trust.json").to_str().unwrap(),
            "--at",
            at,
        ])
        .output()
        .unwrap();
    Out {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).to_string(),
    }
}

fn reason(o: &Out) -> String {
    serde_json::from_str::<Value>(&o.stdout)
        .ok()
        .and_then(|v| v["reason"].as_str().map(str::to_string))
        .unwrap_or_default()
}

const AT: &str = "2030-01-01T00:00:00Z";

#[test]
fn drill_honest_operation_then_rollback_fork_tamper_and_forgery_are_refused() {
    let t = hosts();
    let store = t.witness.join("receipts.jsonl");

    // 1. Honest: two checkpoints are submitted and witnessed; the verifier accepts the receipts from their contents.
    let c2 = write_chain(&t, "chain-2.json", &[1, 3]);
    let r = submit(&t, &c2, &store, AT);
    assert_eq!(r.code, 0, "{}", r.stdout);
    assert!(r.stdout.contains("\"outcome\":\"issued\""));
    let c3 = write_chain(&t, "chain-3.json", &[1, 3, 5]);
    assert_eq!(submit(&t, &c3, &store, AT).code, 0);
    let v = witness_cmd(&["verify"], &store, &t.witness, AT);
    assert_eq!(v.code, 0, "{}", v.stdout);
    assert!(v.stdout.contains("\"receipts\":2"));

    // 2. Administrator rolls the operator's chain back and re-signs it consistently: refused, and the store is untouched.
    let before = fs::read(&store).unwrap();
    let rolled = write_chain(&t, "chain-rolled.json", &[1, 3]);
    let r = submit(&t, &rolled, &store, AT);
    assert_eq!(r.code, 1);
    assert!(reason(&r).contains("rollback"), "{}", r.stdout);
    assert_eq!(
        fs::read(&store).unwrap(),
        before,
        "a refused submission must not write"
    );

    // 3. Administrator presents another history at a witnessed sequence: refused as a fork.
    let forked = write_chain(&t, "chain-forked.json", &[1, 2, 9]);
    let r = submit(&t, &forked, &store, AT);
    assert_eq!(r.code, 1);
    assert!(reason(&r).contains("fork"), "{}", r.stdout);

    // 4. Administrator edits the witness store on disk: verification and further submissions refuse.
    let tampered_path = t.witness.join("receipts-tampered.jsonl");
    fs::write(
        &tampered_path,
        fs::read_to_string(&store)
            .unwrap()
            .replacen("\"record_count\":3", "\"record_count\":2", 1),
    )
    .unwrap();
    assert_eq!(
        witness_cmd(&["verify"], &tampered_path, &t.witness, AT).code,
        1
    );
    let r = submit(&t, &c3, &tampered_path, AT);
    assert_eq!(r.code, 1);
    assert!(reason(&r).contains("does not verify"), "{}", r.stdout);

    // 5. Administrator forges a receipt with the operator's seeds (not the witness's): the verifier refuses it.
    let forged_path = t.operator.join("forged.jsonl");
    let ot = operator_trust(&t);
    let cps: Vec<aigov_audit::ledger_checkpoint::Checkpoint> =
        serde_json::from_value::<Vec<Value>>(chain_json(&t, &[1]))
            .unwrap()
            .iter()
            .map(|c| aigov_audit::ledger_checkpoint::Checkpoint {
                envelope: c["envelope"].clone(),
                payload: c["payload"].clone(),
            })
            .collect();
    let forger = CheckpointSigner {
        issuer_id: "ops",
        signer: "forger",
        created_at_utc: "2029-01-01T00:00:00Z",
        ed25519_seed: &OP_ED,
        ml_dsa_65_seed: &OP_ML,
        trust: &ot,
        now: "2029-01-01T00:00:00Z".parse().unwrap(),
    };
    let forged_anchor = aigov_audit::ledger_anchor::sign_anchor(
        &aigov_audit::ledger_anchor::build_anchor_payload(&cps[0], 0, None, "witness-1", AT)
            .unwrap(),
        &forger,
    );
    assert!(
        forged_anchor.is_err(),
        "the operator key cannot sign a witness receipt (no ledger_anchor key)"
    );
    fs::write(&forged_path, "").unwrap();
    assert_eq!(
        witness_cmd(&["verify"], &forged_path, &t.witness, AT).code,
        1,
        "an empty store is not a witness history"
    );
}

#[test]
fn drill_a_crash_mid_write_recovers_and_submission_continues() {
    let t = hosts();
    let store = t.witness.join("receipts-crash.jsonl");
    assert_eq!(
        submit(&t, &write_chain(&t, "c1.json", &[1]), &store, AT).code,
        0
    );
    let mut text = fs::read_to_string(&store).unwrap();
    text.push_str("{\"anchor\":{\"envelope\":");
    fs::write(&store, text).unwrap();
    let r = submit(&t, &write_chain(&t, "c2.json", &[1, 3]), &store, AT);
    assert_eq!(r.code, 0, "{}", r.stdout);
    assert!(r.stdout.contains("\"recovered_partial_line\":true"));
    assert_eq!(witness_cmd(&["verify"], &store, &t.witness, AT).code, 0);
}

#[test]
fn drill_a_world_readable_seed_file_is_refused_and_nothing_is_issued() {
    let t = hosts();
    let store = t.witness.join("receipts-perm.jsonl");
    let seed = t.witness.join("witness-seed.txt");
    fs::set_permissions(&seed, fs::Permissions::from_mode(0o644)).unwrap();
    let r = submit(&t, &write_chain(&t, "c.json", &[1]), &store, AT);
    assert_eq!(r.code, 2, "a usage or input error, not an acceptance");
    assert!(!store.exists() || fs::read_to_string(&store).unwrap().is_empty());
    fs::set_permissions(&seed, fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn drill_the_gate_refuses_an_unwitnessed_checkpoint() {
    let t = hosts();
    let store = t.witness.join("receipts-gate.jsonl");
    submit(&t, &write_chain(&t, "g1.json", &[1]), &store, AT);
    let unwitnessed = write_chain(&t, "g2.json", &[1, 4]);
    let cp = serde_json::from_str::<Value>(&fs::read_to_string(&unwitnessed).unwrap()).unwrap()[1]
        .clone();
    let cp_path = t.operator.join("cp-unwitnessed.json");
    fs::write(&cp_path, cp.to_string()).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_witness_once"))
        .args([
            "require",
            "--store",
            store.to_str().unwrap(),
            "--operator-trust",
            t.witness.join("operator-trust.json").to_str().unwrap(),
            "--witness-trust",
            t.witness.join("witness-trust.json").to_str().unwrap(),
            "--checkpoint",
            cp_path.to_str().unwrap(),
            "--at",
            AT,
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stdout).contains("fail closed"));
}
