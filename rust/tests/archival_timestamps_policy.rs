//! Archival statuses for a signed policy in Rust, with and without a verified RFC 3161 token.
//! Mirrors python/tests/test_rfc3161_timestamps.py. The TSA is a local test fixture.

use aigov_audit::contracts::AIGovPolicyV1;
use aigov_audit::policy_signing::{
    check_policy_signatures_archival, kid_for_verifying_key, policy_payload_digest_sha256,
    policy_signature_digest_v3, PolicyTrustStore, ALG_ED25519,
};
use aigov_audit::rfc3161::build_timestamp_request;
use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

const UNSIGNED: &str =
    include_str!("../../examples/agent-reference/policies/core_policy.unsigned.json");
const SEED: [u8; 32] = [7u8; 32];

fn openssl_available() -> bool {
    Command::new("openssl")
        .arg("version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn run(dir: &Path, args: &[&str]) {
    let out = Command::new("openssl")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("openssl");
    assert!(
        out.status.success(),
        "openssl {:?}: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn make_tsa(dir: &Path) {
    run(
        dir,
        &[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            "ca.key",
            "-out",
            "ca.pem",
            "-subj",
            "/CN=test-root",
            "-days",
            "2",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
    );
    run(
        dir,
        &[
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            "tsa.key",
            "-out",
            "tsa.csr",
            "-subj",
            "/CN=test-tsa",
        ],
    );
    std::fs::write(
        dir.join("tsa.ext"),
        "extendedKeyUsage=critical,timeStamping\nkeyUsage=critical,digitalSignature\n",
    )
    .unwrap();
    run(
        dir,
        &[
            "x509",
            "-req",
            "-in",
            "tsa.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-out",
            "tsa.pem",
            "-days",
            "2",
            "-extfile",
            "tsa.ext",
        ],
    );
    std::fs::write(dir.join("tsa.cnf"), "[ tsa ]\ndefault_tsa = tsa_config1\n\n[ tsa_config1 ]\ndir = ./\ndefault_policy = 1.2.3.4.5\ndigests = sha256\naccuracy = secs:1\nordering = no\ntsa_name = yes\ness_cert_id_alg = sha256\nsigner_digest = sha256\ncrypto_device = builtin\nserial = ./tsa_serial\n").unwrap();
    std::fs::write(dir.join("tsa_serial"), "01\n").unwrap();
}

fn cfg(ca: &Path) -> aigov_audit::policy_signing::TimestampTrustConfig<'_> {
    aigov_audit::policy_signing::TimestampTrustConfig {
        ca_file: ca,
        untrusted_file: None,
        expected_policy_oid: None,
        crl_files: &[],
    }
}

fn token(dir: &Path, sig_bytes: &[u8], nonce: u64) -> String {
    let imprint = aigov_audit::rfc3161::signature_imprint(sig_bytes);
    std::fs::write(
        dir.join("req.tsq"),
        build_timestamp_request(&imprint, nonce).unwrap(),
    )
    .unwrap();
    run(
        dir,
        &[
            "ts",
            "-reply",
            "-config",
            "tsa.cnf",
            "-queryfile",
            "req.tsq",
            "-signer",
            "tsa.pem",
            "-inkey",
            "tsa.key",
            "-chain",
            "ca.pem",
            "-out",
            "resp.tsr",
        ],
    );
    base64::engine::general_purpose::STANDARD.encode(std::fs::read(dir.join("resp.tsr")).unwrap())
}

/// A policy with one v3 signature (and optional timestamp) made with SEED.
fn signed_policy(
    sig_b64_out: &mut String,
    sig_bytes_out: &mut Vec<u8>,
    ts: Option<(String, u64)>,
) -> AIGovPolicyV1 {
    let mut doc: Value = serde_json::from_str(UNSIGNED).unwrap();
    let policy: AIGovPolicyV1 = serde_json::from_value(doc.clone()).unwrap();
    let digest = policy_payload_digest_sha256(&policy);
    let sk = SigningKey::from_bytes(&SEED);
    let kid = kid_for_verifying_key(&sk.verifying_key());
    let issuer = policy.issuer.issuer_id.clone();
    let created = "2026-12-01T00:00:00Z";
    let record_digest =
        policy_signature_digest_v3(&digest, &issuer, "ci", created, None, ALG_ED25519, &kid);
    let sig = sk.sign(record_digest.as_bytes());
    *sig_bytes_out = sig.to_bytes().to_vec();
    *sig_b64_out = base64::engine::general_purpose::STANDARD.encode(sig.to_bytes());
    let mut record = json!({
        "kind": "ed25519",
        "payload_version": 3,
        "alg": ALG_ED25519,
        "kid": kid,
        "signer": "ci",
        "created_at_utc": created,
        "expires_at_utc": null,
        "payload_digest_sha256": record_digest,
        "signature": {"encoding": "base64", "value": sig_b64_out.clone()},
        "sigstore": null
    });
    if let Some((tok, nonce)) = ts {
        record["timestamp"] = json!({"type": "rfc3161", "token_base64": tok, "nonce": nonce});
    }
    doc["signatures"] = json!([record]);
    serde_json::from_value(doc).unwrap()
}

fn trust(
    issuer: &str,
    activated_days_ago: i64,
    max_days: i64,
    revoked_at: Option<DateTime<Utc>>,
) -> PolicyTrustStore {
    let sk = SigningKey::from_bytes(&SEED);
    let vk = sk.verifying_key();
    let kid = kid_for_verifying_key(&vk);
    let mut keys = BTreeMap::new();
    keys.insert(issuer.to_string(), vec![vk]);
    let mut revoked = BTreeMap::new();
    if let Some(r) = revoked_at {
        revoked.insert(issuer.to_string(), BTreeMap::from([(kid.clone(), r)]));
    }
    let mut acts = BTreeMap::new();
    acts.insert(
        issuer.to_string(),
        BTreeMap::from([(kid, Utc::now() - Duration::days(activated_days_ago))]),
    );
    let mut max = BTreeMap::new();
    max.insert(issuer.to_string(), max_days);
    PolicyTrustStore {
        ed25519_pubkeys: keys,
        revoked_keys: revoked,
        max_active_days: max,
        activations: acts,
    }
}

#[test]
fn verified_timestamp_yields_time_verified_status() {
    if !openssl_available() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    make_tsa(dir.path());
    let mut sig_b64 = String::new();
    let mut sig_bytes = Vec::new();
    let unsigned_policy = signed_policy(&mut sig_b64, &mut sig_bytes, None);
    let tok = token(dir.path(), &sig_bytes, 4242);
    let policy = signed_policy(&mut sig_b64, &mut sig_bytes, Some((tok, 4242)));
    let ca = dir.path().join("ca.pem");
    let t = trust(&unsigned_policy.issuer.issuer_id, 10, 90, None);
    let r = &check_policy_signatures_archival(&t, &policy, Some(&cfg(&ca)))[0];
    // No expected TSA policy and no revocation data configured: partially verified, never fully verified.
    assert_eq!(
        r.status(),
        "signature_valid_time_partially_verified",
        "{:?}",
        r.timestamp_reason
    );
    assert!(r.signing_time_verified());
    assert_eq!(r.window_at_verified_time.as_deref(), Some("active"));
}

#[test]
fn verified_time_after_revocation_is_reported() {
    if !openssl_available() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    make_tsa(dir.path());
    let mut sig_b64 = String::new();
    let mut sig_bytes = Vec::new();
    let unsigned = signed_policy(&mut sig_b64, &mut sig_bytes, None);
    let tok = token(dir.path(), &sig_bytes, 5151);
    let policy = signed_policy(&mut sig_b64, &mut sig_bytes, Some((tok, 5151)));
    let t = trust(
        &unsigned.issuer.issuer_id,
        10,
        90,
        Some(Utc::now() - Duration::days(1)),
    );
    let r =
        &check_policy_signatures_archival(&t, &policy, Some(&cfg(&dir.path().join("ca.pem"))))[0];
    assert_eq!(r.status(), "signed_after_revocation");
}

#[test]
fn outside_active_period_at_verified_time_is_reported() {
    if !openssl_available() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    make_tsa(dir.path());
    let mut sig_b64 = String::new();
    let mut sig_bytes = Vec::new();
    let unsigned = signed_policy(&mut sig_b64, &mut sig_bytes, None);
    let tok = token(dir.path(), &sig_bytes, 6161);
    let policy = signed_policy(&mut sig_b64, &mut sig_bytes, Some((tok, 6161)));
    let t = trust(&unsigned.issuer.issuer_id, 200, 90, None);
    let r =
        &check_policy_signatures_archival(&t, &policy, Some(&cfg(&dir.path().join("ca.pem"))))[0];
    assert_eq!(r.status(), "signed_outside_active_period");
}

#[test]
fn without_timestamp_the_time_stays_unverified() {
    let mut sig_b64 = String::new();
    let mut sig_bytes = Vec::new();
    let policy = signed_policy(&mut sig_b64, &mut sig_bytes, None);
    let t = trust(&policy.issuer.issuer_id, 10, 90, None);
    let r = &check_policy_signatures_archival(&t, &policy, None)[0];
    assert_eq!(r.status(), "signature_valid_time_unverified");
    assert!(!r.signing_time_verified());
}

#[test]
fn timestamp_with_wrong_nonce_gives_no_time() {
    if !openssl_available() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    make_tsa(dir.path());
    let mut sig_b64 = String::new();
    let mut sig_bytes = Vec::new();
    let unsigned = signed_policy(&mut sig_b64, &mut sig_bytes, None);
    let tok = token(dir.path(), &sig_bytes, 7000);
    let policy = signed_policy(&mut sig_b64, &mut sig_bytes, Some((tok, 7001)));
    let t = trust(&unsigned.issuer.issuer_id, 10, 90, None);
    let r =
        &check_policy_signatures_archival(&t, &policy, Some(&cfg(&dir.path().join("ca.pem"))))[0];
    assert!(!r.signing_time_verified());
    assert_eq!(r.status(), "signature_valid_time_unverified");
}
