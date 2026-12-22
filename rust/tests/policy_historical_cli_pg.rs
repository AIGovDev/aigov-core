//! The historical verification command against a real PostgreSQL acceptance record. Ignored by default; run with
//!   AIGOV_TEST_PG_ADMIN_URL=postgres://... cargo test --locked --test policy_historical_cli_pg -- --ignored
mod common;

use aigov_audit::crypto_trust::{
    payload_digest, public_keys_for_seeds, sign_envelope, SignRequest,
};
use aigov_audit::db;
use aigov_audit::policy_anchor::{reconcile_and_commit, PendingAnchor};
use aigov_audit::policy_signing::policy_payload_digest_sha256;
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use std::path::Path;
use std::process::Command;

const ED: [u8; 32] = [0x51; 32];
const ML: [u8; 32] = [0x52; 32];

fn trust_doc(revoked_at: Option<&str>) -> Value {
    let (ed, ml) = public_keys_for_seeds(&ED, &ML).unwrap();
    json!({
        "schema": "aigov.crypto_trust.v3",
        "issuers": [{ "issuer_id": common::ISSUER, "keys": [{
            "profile": "hybrid-v1",
            "ed25519_public_key_base64": STANDARD.encode(ed),
            "ml_dsa_65_public_key_base64": STANDARD.encode(ml),
            "purposes": ["policy_bundle"],
            "tenants": ["*"],
            "active_from_utc": "2020-01-01T00:00:00Z",
            "active_until_utc": null,
            "revoked_at_utc": revoked_at,
        }]}]
    })
}

fn signed_bundle() -> Value {
    let trust = aigov_audit::crypto_trust::load_trust(&trust_doc(None)).unwrap();
    let raw = common::base_policy();
    let payload = {
        let mut p = raw.clone();
        p.as_object_mut().unwrap().remove("signatures");
        p
    };
    let digest = payload_digest(&payload).unwrap();
    let env = sign_envelope(&SignRequest {
        purpose: "policy_bundle",
        issuer_id: common::ISSUER,
        signer: "gov-ci",
        created_at_utc: "2026-01-01T00:00:00Z",
        expires_at_utc: None,
        payload: &payload,
        ed25519_seed: &ED,
        ml_dsa_65_seed: &ML,
        trust: &trust,
        now: "2026-06-01T00:00:00Z".parse().unwrap(),
        profile: "hybrid-v1",
        policy_bundle_digest: Some(&digest),
    })
    .unwrap();
    let mut doc = raw;
    doc["signatures"] = json!([{
        "kind": "hybrid-v1", "signer": "gov-ci", "created_at_utc": "2026-01-01T00:00:00Z",
        "payload_digest_sha256": digest, "envelope": env,
    }]);
    doc
}

fn write(dir: &Path, name: &str, doc: &Value) -> std::path::PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, serde_json::to_string(doc).unwrap()).unwrap();
    p
}

fn run(bundle: &Path, trust: &Path, url: &str) -> (i32, Value) {
    run_at(bundle, trust, url, None)
}

fn run_at(bundle: &Path, trust: &Path, url: &str, now: Option<&str>) -> (i32, Value) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_policy_historical_verify_once"));
    cmd.env("DATABASE_URL", url)
        .env_remove("AIGOV_DATABASE_URL");
    if let Some(now) = now {
        cmd.arg("--now").arg(now);
    }
    let out = cmd.arg(bundle).arg(trust).output().expect("runs");
    let report: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
    (out.status.code().unwrap_or(-1), report)
}

#[tokio::test]
#[ignore = "requires AIGOV_TEST_PG_ADMIN_URL (PostgreSQL)"]
async fn the_command_reports_historical_validity_separately_from_current_authorization() {
    let url = common::fresh_database_url()
        .await
        .expect("AIGOV_TEST_PG_ADMIN_URL");
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .unwrap();
    db::run_sqlx_migrations(&pool).await.unwrap();

    let bundle = signed_bundle();
    let digest = policy_payload_digest_sha256(&serde_json::from_value(bundle.clone()).unwrap());
    let ledger = tempfile::tempdir().unwrap();
    let l = ledger.path().join("ledger");
    std::fs::create_dir(&l).unwrap();
    reconcile_and_commit(
        &pool,
        &PendingAnchor {
            ledger_dir: l.clone(),
            policy_id: "tb-policy".to_string(),
            version_raw: "1".to_string(),
            digest_sha256: digest,
        },
    )
    .await
    .unwrap();

    let dir = tempfile::tempdir().unwrap();
    let trust_ok = write(dir.path(), "trust-ok.json", &trust_doc(None));
    let bundle_path = write(dir.path(), "bundle.json", &bundle);

    // Recorded acceptance, nothing revoked: valid historically and authorized now.
    let (code, report) = run(&bundle_path, &trust_ok, &url);
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["historical_verdict"], "valid");
    assert_eq!(report["history_status"], "recorded");
    assert_eq!(report["current_authorization"], "authorized");

    // The key is revoked in 2029, after the database accepted the revision: still historically valid, not authorized now.
    let trust_later = write(
        dir.path(),
        "trust-revoked.json",
        &trust_doc(Some("2029-06-01T00:00:00Z")),
    );
    // Evaluated today (before the revocation) it is still authorized; evaluated in 2030 it is refused.
    let (code, report) = run(&bundle_path, &trust_later, &url);
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["historical_verdict"], "valid");
    assert_eq!(report["current_authorization"], "authorized");
    let (code, report) = run_at(
        &bundle_path,
        &trust_later,
        &url,
        Some("2030-01-01T00:00:00Z"),
    );
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["historical_verdict"], "valid");
    assert_eq!(report["current_authorization"], "refused");

    // A revision the database never accepted: unavailable, never valid.
    let mut unrecorded = bundle.clone();
    unrecorded["version"] = json!("2");
    let unrecorded_path = write(dir.path(), "unrecorded.json", &unrecorded);
    let (code, report) = run(&unrecorded_path, &trust_ok, &url);
    assert_eq!(code, 2, "{report}");
    assert_eq!(report["historical_verdict"], "unavailable");
    assert_eq!(report["history_status"], "missing");
}
