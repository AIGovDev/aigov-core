//! The offline verifier, run as a process on files only: a valid bundle verifies with exit 0; each tampered input is refused
//! at the right stage with exit 1; a malformed invocation exits 2. A manifest judged at its key time stays valid after a
//! later revocation when the verifier supplies that key time.
mod common;

use aigov_audit::audit_store::{genesis_hash, ChainSnapshot};
use aigov_audit::crypto_trust::public_keys_for_seeds;
use aigov_audit::evidence_manifest::{build_manifest_payload, sign_manifest};
use aigov_audit::ledger_checkpoint::{build_payload, sign_checkpoint, CheckpointSigner};
use aigov_audit::registry_snapshot::{build_snapshot_payload, sign_snapshot};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::process::Command;

const ADM_ED: [u8; 32] = [0xb1; 32];
const ADM_ML: [u8; 32] = [0xb2; 32];
const OP_ED: [u8; 32] = [0xb3; 32];
const OP_ML: [u8; 32] = [0xb4; 32];
const M_ED: [u8; 32] = [0xb5; 32];
const M_ML: [u8; 32] = [0xb6; 32];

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

fn ops_trust(manifest_revoked: Option<&str>) -> Value {
    json!({"schema": "aigov.crypto_trust.v2", "issuers": [{"issuer_id": "ops", "keys": [
        key(&M_ED, &M_ML, &["evidence_manifest"], manifest_revoked),
        key(&OP_ED, &OP_ML, &["ledger_checkpoint"], None),
    ]}]})
}

fn admin_trust() -> Value {
    json!({"schema": "aigov.crypto_trust.v2", "issuers": [{"issuer_id": "root", "keys": [
        key(&ADM_ED, &ADM_ML, &["registry_snapshot"], None),
    ]}]})
}

fn signer<'a>(
    issuer: &'a str,
    name: &'a str,
    ed: &'a [u8; 32],
    ml: &'a [u8; 32],
    t: &'a aigov_audit::crypto_trust::TrustStore,
    now: &str,
) -> CheckpointSigner<'a> {
    CheckpointSigner {
        issuer_id: issuer,
        signer: name,
        created_at_utc: "2029-01-01T00:00:00Z",
        ed25519_seed: ed,
        ml_dsa_65_seed: ml,
        trust: t,
        now: now.parse().unwrap(),
    }
}

struct Bundle {
    dir: PathBuf,
    _guard: tempfile::TempDir,
}

const EVIDENCE: [(&str, &[u8]); 2] = [
    ("report.json", b"{\"decision\":\"approved\"}"),
    ("card.md", b"# card"),
];

/// Write a complete, valid bundle: manifest, checkpoints, snapshots, both trust roots, and the evidence files.
fn write_bundle(manifest_revoked: Option<&str>) -> Bundle {
    let guard = tempfile::tempdir().unwrap();
    let dir = guard.path().to_path_buf();
    let ops = aigov_audit::crypto_trust::load_trust(&ops_trust(manifest_revoked)).unwrap();
    let adm = aigov_audit::crypto_trust::load_trust(&admin_trust()).unwrap();
    let ops_for_signing = aigov_audit::crypto_trust::load_trust(&ops_trust(None)).unwrap();

    let snap = ChainSnapshot {
        record_count: 0,
        head_hash: genesis_hash().to_string(),
        record_hashes: vec![],
    };
    let cp_payload = build_payload("ledger-main", 0, None, &snap).unwrap();
    let cp_env = sign_checkpoint(
        &cp_payload,
        &signer(
            "ops",
            "operator",
            &OP_ED,
            &OP_ML,
            &ops_for_signing,
            "2029-01-01T00:00:00Z",
        ),
    )
    .unwrap();
    let checkpoint = aigov_audit::ledger_checkpoint::Checkpoint {
        envelope: cp_env.clone(),
        payload: cp_payload.clone(),
    };

    let reg = json!({"schema": "aigov.crypto_trust.v2", "issuers": [{"issuer_id": "ops", "keys": [key(&OP_ED, &OP_ML, &["ledger_checkpoint"], None)]}]});
    let admin = signer(
        "root",
        "registry-admin",
        &ADM_ED,
        &ADM_ML,
        &adm,
        "2029-01-01T00:00:00Z",
    );
    let sp = build_snapshot_payload(&reg, 0, None).unwrap();
    let ss = sign_snapshot(&sp, &reg, &admin).unwrap();

    let policy =
        vec![json!({"policy_id": "gov-main", "revision": 7, "digest_sha256": "a".repeat(64)})];
    let mp = build_manifest_payload(
        "manifest-1",
        &EVIDENCE,
        &policy,
        &checkpoint,
        std::slice::from_ref(&ss),
    )
    .unwrap();
    let ms = sign_manifest(
        &mp,
        &signer(
            "ops",
            "manifest-signer",
            &M_ED,
            &M_ML,
            &ops,
            "2029-03-01T00:00:00Z",
        ),
    )
    .unwrap();

    let write = |name: &str, v: &Value| {
        std::fs::write(dir.join(name), serde_json::to_string(v).unwrap()).unwrap()
    };
    write(
        "manifest.json",
        &json!({"envelope": ms.envelope, "payload": ms.payload}),
    );
    write(
        "checkpoints.json",
        &json!([{"envelope": cp_env, "payload": cp_payload}]),
    );
    write(
        "snapshots.json",
        &json!([{"envelope": ss.envelope, "payload": ss.payload, "registry": ss.registry}]),
    );
    write("trust.json", &ops_trust(manifest_revoked));
    write("admin-trust.json", &admin_trust());
    for (n, b) in EVIDENCE {
        std::fs::write(dir.join(n), b).unwrap();
    }
    Bundle { dir, _guard: guard }
}

struct Run {
    code: i32,
    stdout: String,
}

fn run(b: &Bundle, extra: &[&str], evidence: &[(&str, &str)]) -> Run {
    let d = &b.dir;
    let p = |n: &str| d.join(n).to_string_lossy().to_string();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_evidence_verify_offline"));
    cmd.args([
        "--manifest",
        &p("manifest.json"),
        "--checkpoints",
        &p("checkpoints.json"),
        "--snapshots",
        &p("snapshots.json"),
        "--trust",
        &p("trust.json"),
        "--admin-trust",
        &p("admin-trust.json"),
    ]);
    cmd.args(extra);
    for (name, file) in evidence {
        cmd.arg("--evidence").arg(format!("{name}={}", p(file)));
    }
    let out = cmd.output().unwrap();
    Run {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).to_string(),
    }
}

fn evidence_files() -> [(&'static str, &'static str); 2] {
    [("report.json", "report.json"), ("card.md", "card.md")]
}

#[test]
fn a_valid_bundle_verifies_offline_with_exit_zero() {
    let b = write_bundle(None);
    let r = run(&b, &["--at", "2030-01-01T00:00:00Z"], &evidence_files());
    assert_eq!(r.code, 0, "{}", r.stdout);
    let v: Value = serde_json::from_str(&r.stdout).unwrap();
    assert_eq!(v["verdict"], "valid");
    assert_eq!(v["evidence_items"], 2);
    assert!(v["not_checked"]
        .as_array()
        .unwrap()
        .iter()
        .any(|x| x == "ledger contents"));
}

#[test]
fn altered_evidence_is_refused_at_the_manifest_stage() {
    let b = write_bundle(None);
    std::fs::write(b.dir.join("report.json"), b"{\"decision\":\"denied\"}").unwrap();
    let r = run(&b, &["--at", "2030-01-01T00:00:00Z"], &evidence_files());
    assert_eq!(r.code, 1);
    let v: Value = serde_json::from_str(&r.stdout).unwrap();
    assert_eq!(v["stage"], "manifest");
    assert!(v["reason"].as_str().unwrap().contains("altered"));
}

#[test]
fn a_tampered_snapshot_is_refused_at_the_snapshot_stage() {
    let b = write_bundle(None);
    let text = std::fs::read_to_string(b.dir.join("snapshots.json")).unwrap();
    let edited = text.replacen("\"key_count\":1", "\"key_count\":9", 1);
    assert_ne!(text, edited);
    std::fs::write(b.dir.join("snapshots.json"), edited).unwrap();
    let r = run(&b, &["--at", "2030-01-01T00:00:00Z"], &evidence_files());
    assert_eq!(r.code, 1);
    assert_eq!(
        serde_json::from_str::<Value>(&r.stdout).unwrap()["stage"],
        "snapshots"
    );
}

#[test]
fn a_tampered_checkpoint_is_refused_at_the_checkpoint_stage() {
    let b = write_bundle(None);
    let text = std::fs::read_to_string(b.dir.join("checkpoints.json")).unwrap();
    let edited = text.replacen("\"record_count\":0", "\"record_count\":1", 1);
    assert_ne!(text, edited);
    std::fs::write(b.dir.join("checkpoints.json"), edited).unwrap();
    let r = run(&b, &["--at", "2030-01-01T00:00:00Z"], &evidence_files());
    assert_eq!(r.code, 1);
    assert_eq!(
        serde_json::from_str::<Value>(&r.stdout).unwrap()["stage"],
        "checkpoints"
    );
}

#[test]
fn a_malformed_invocation_exits_two() {
    let b = write_bundle(None);
    let p = |n: &str| b.dir.join(n).to_string_lossy().to_string();
    let out = Command::new(env!("CARGO_BIN_EXE_evidence_verify_offline"))
        .args(["--manifest", &p("manifest.json")])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let bad_time = run(&b, &["--at", "not-a-time"], &evidence_files());
    assert_eq!(bad_time.code, 2);
}

#[test]
fn a_manifest_judged_at_its_key_time_stays_valid_after_revocation() {
    // The manifest key is revoked on 2029-06-01. Judged at 2029-03-01 it is valid; judged now it is refused.
    let b = write_bundle(Some("2029-06-01T00:00:00Z"));
    let then = run(
        &b,
        &[
            "--at",
            "2030-01-01T00:00:00Z",
            "--key-time",
            "2029-03-01T00:00:00Z",
        ],
        &evidence_files(),
    );
    assert_eq!(then.code, 0, "{}", then.stdout);
    let now = run(&b, &["--at", "2030-01-01T00:00:00Z"], &evidence_files());
    assert_eq!(now.code, 1);
    assert!(
        serde_json::from_str::<Value>(&now.stdout).unwrap()["reason"]
            .as_str()
            .unwrap()
            .contains("key_revoked")
    );
}
