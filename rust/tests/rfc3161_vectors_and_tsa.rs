//! RFC 3161 in Rust: the request bytes match the shared Python fixture, and tokens are verified
//! against a locally generated test TSA (a fixture, not a production trust root).

use aigov_audit::rfc3161::{
    build_timestamp_request, verify_signature_timestamp, verify_timestamp_response,
};
use base64::Engine;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

const REQUEST_VECTORS: &str = include_str!("../../contracts/fixtures/rfc3161-request-vectors.json");

#[test]
fn request_bytes_match_the_shared_fixture() {
    let doc: Value = serde_json::from_str(REQUEST_VECTORS).unwrap();
    for v in doc["vectors"].as_array().unwrap() {
        let imprint = hex::decode(v["message_sha256_hex"].as_str().unwrap()).unwrap();
        let nonce = v["nonce"].as_u64().unwrap();
        let der = build_timestamp_request(&imprint, nonce).unwrap();
        assert_eq!(
            hex::encode(&der),
            v["expected_request_der_hex"].as_str().unwrap(),
            "vector {}",
            v["name"]
        );
    }
}

fn openssl_ok() -> bool {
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
        "openssl {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

struct Pki {
    dir: tempfile::TempDir,
}

fn pki() -> Pki {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    run(
        d,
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
        d,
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
        d.join("tsa.ext"),
        "extendedKeyUsage=critical,timeStamping\nkeyUsage=critical,digitalSignature\n",
    )
    .unwrap();
    run(
        d,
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
    std::fs::write(
        d.join("tsa.cnf"),
        "[ tsa ]\ndefault_tsa = tsa_config1\n\n[ tsa_config1 ]\ndir = ./\ndefault_policy = 1.2.3.4.5\n\
digests = sha256\naccuracy = secs:1\nordering = no\ntsa_name = yes\ness_cert_id_alg = sha256\nsigner_digest = sha256\ncrypto_device = builtin\nserial = ./tsa_serial\n",
    )
    .unwrap();
    std::fs::write(d.join("tsa_serial"), "01\n").unwrap();
    run(
        d,
        &[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            "other.key",
            "-out",
            "other.pem",
            "-subj",
            "/CN=other-root",
            "-days",
            "2",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
    );
    // Configuration for `openssl ca` (used by `x509_window`): a CA database, a serial file, and the TSA extensions.
    std::fs::write(d.join("index.txt"), "").unwrap();
    std::fs::write(d.join("ca_serial"), "02\n").unwrap();
    std::fs::write(
        d.join("ca.cnf"),
        "[ ca ]\ndefault_ca = test_ca\n\n[ test_ca ]\ndir = ./\ndatabase = ./index.txt\nnew_certs_dir = ./\n\
serial = ./ca_serial\ncertificate = ./ca.pem\nprivate_key = ./ca.key\ndefault_md = sha256\npolicy = policy_any\n\
unique_subject = no\ncopy_extensions = none\n\n[ policy_any ]\ncommonName = supplied\n",
    )
    .unwrap();
    std::fs::write(
        d.join("tsa_ext.cnf"),
        "[ tsa_ext ]\nextendedKeyUsage=critical,timeStamping\nkeyUsage=critical,digitalSignature\n",
    )
    .unwrap();
    Pki { dir }
}

/// A token over the signature's imprint and nonce, produced by the OpenSSL TSA on our DER request.
fn token(p: &Pki, sig_b64: &str, nonce: u64) -> String {
    let sig = base64::engine::general_purpose::STANDARD
        .decode(sig_b64)
        .unwrap();
    let imprint = aigov_audit::rfc3161::signature_imprint(&sig);
    let req = build_timestamp_request(&imprint, nonce).unwrap();
    let d = p.dir.path();
    std::fs::write(d.join("req.tsq"), &req).unwrap();
    run(
        d,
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
    base64::engine::general_purpose::STANDARD.encode(std::fs::read(d.join("resp.tsr")).unwrap())
}

fn sig(seed: u8) -> String {
    base64::engine::general_purpose::STANDARD.encode([seed; 64])
}

fn ca(p: &Pki) -> PathBuf {
    p.dir.path().join("ca.pem")
}

#[test]
fn valid_token_verifies_with_gen_time() {
    if !openssl_ok() {
        eprintln!("skipped: openssl not available");
        return;
    }
    let p = pki();
    let s = sig(7);
    let t = token(&p, &s, 424242);
    let r = verify_signature_timestamp(&s, &t, 424242, &ca(&p), None, None, &[]);
    assert!(r.verified(), "{}", r.reason);
    assert!(r.gen_time_utc.is_some());
}

#[test]
fn token_for_another_signature_is_not_verified() {
    if !openssl_ok() {
        return;
    }
    let p = pki();
    let t = token(&p, &sig(7), 555);
    assert!(!verify_signature_timestamp(&sig(9), &t, 555, &ca(&p), None, None, &[]).verified());
}

#[test]
fn wrong_nonce_is_not_verified() {
    if !openssl_ok() {
        return;
    }
    let p = pki();
    let t = token(&p, &sig(7), 777);
    assert!(!verify_signature_timestamp(&sig(7), &t, 778, &ca(&p), None, None, &[]).verified());
}

#[test]
fn untrusted_root_is_not_verified_and_gives_no_time() {
    if !openssl_ok() {
        return;
    }
    let p = pki();
    let s = sig(7);
    let t = token(&p, &s, 888);
    let r = verify_signature_timestamp(
        &s,
        &t,
        888,
        &p.dir.path().join("other.pem"),
        None,
        None,
        &[],
    );
    assert!(!r.verified());
    assert!(r.gen_time_utc.is_none());
}

#[test]
fn missing_ca_file_is_not_verified() {
    if !openssl_ok() {
        return;
    }
    let p = pki();
    let s = sig(7);
    let t = token(&p, &s, 999);
    let r = verify_signature_timestamp(
        &s,
        &t,
        999,
        &p.dir.path().join("no-such.pem"),
        None,
        None,
        &[],
    );
    assert!(!r.verified());
    // response-level check too
    let req =
        build_timestamp_request(&aigov_audit::rfc3161::signature_imprint(&[7u8; 64]), 999).unwrap();
    let resp = base64::engine::general_purpose::STANDARD
        .decode(&t)
        .unwrap();
    assert!(!verify_timestamp_response(
        &resp,
        &req,
        &p.dir.path().join("no-such.pem"),
        None,
        None,
        &[]
    )
    .verified());
}

// --- Long-term validation: the TSA certificate expires after the token's genTime ----------------

/// Issues the TSA certificate with an explicit validity window. `openssl x509` only takes `-not_before/-not_after` in
/// OpenSSL 3.4 and later, so this uses `openssl ca -startdate/-enddate`, which OpenSSL 3.0 (the CI runner) also supports.
fn x509_window(
    p: &Pki,
    name: &str,
    not_before: chrono::DateTime<chrono::Utc>,
    not_after: chrono::DateTime<chrono::Utc>,
) {
    let fmt = "%Y%m%d%H%M%SZ";
    run(
        p.dir.path(),
        &[
            "ca",
            "-batch",
            "-config",
            "ca.cnf",
            "-in",
            "tsa.csr",
            "-out",
            name,
            "-extfile",
            "tsa_ext.cnf",
            "-extensions",
            "tsa_ext",
            "-md",
            "sha256",
            "-notext",
            "-startdate",
            &not_before.format(fmt).to_string(),
            "-enddate",
            &not_after.format(fmt).to_string(),
        ],
    );
}

fn token_with_signer(p: &Pki, sig_b64: &str, nonce: u64, signer: &str) -> String {
    let sig = base64::engine::general_purpose::STANDARD
        .decode(sig_b64)
        .unwrap();
    let req =
        build_timestamp_request(&aigov_audit::rfc3161::signature_imprint(&sig), nonce).unwrap();
    let d = p.dir.path();
    std::fs::write(d.join("w.tsq"), &req).unwrap();
    run(
        d,
        &[
            "ts",
            "-reply",
            "-config",
            "tsa.cnf",
            "-queryfile",
            "w.tsq",
            "-signer",
            signer,
            "-inkey",
            "tsa.key",
            "-chain",
            "ca.pem",
            "-out",
            "w.tsr",
        ],
    );
    base64::engine::general_purpose::STANDARD.encode(std::fs::read(d.join("w.tsr")).unwrap())
}

#[test]
fn token_stays_verifiable_after_tsa_certificate_expires() {
    if !openssl_ok() {
        return;
    }
    use chrono::{Duration, Utc};
    let p = pki();
    let now = Utc::now();
    x509_window(
        &p,
        "tsa_short.pem",
        now - Duration::seconds(60),
        now + Duration::seconds(12),
    );
    let s = sig(21);
    let t = token_with_signer(&p, &s, 31337, "tsa_short.pem");
    assert!(verify_signature_timestamp(&s, &t, 31337, &ca(&p), None, None, &[]).verified());
    // Wait until the certificate has expired at the current time.
    let wait = (now + Duration::seconds(15) - Utc::now())
        .to_std()
        .unwrap_or_default();
    std::thread::sleep(wait);
    // The plain check at the current time fails: this is the limit the code avoids.
    let raw = Command::new("openssl")
        .args([
            "ts",
            "-verify",
            "-in",
            "w.tsr",
            "-queryfile",
            "w.tsq",
            "-CAfile",
            "ca.pem",
        ])
        .current_dir(p.dir.path())
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&raw.stdout),
        String::from_utf8_lossy(&raw.stderr)
    );
    assert!(!text.contains("Verification: OK"));
    // The archival check at genTime still verifies.
    let r = verify_signature_timestamp(&s, &t, 31337, &ca(&p), None, None, &[]);
    assert!(r.verified(), "{}", r.reason);
}

#[test]
fn token_from_certificate_not_yet_valid_at_gen_time_is_refused() {
    if !openssl_ok() {
        return;
    }
    use chrono::{Duration, Utc};
    let p = pki();
    let now = Utc::now();
    x509_window(
        &p,
        "tsa_future.pem",
        now + Duration::hours(1),
        now + Duration::hours(2),
    );
    let s = sig(22);
    let t = token_with_signer(&p, &s, 4711, "tsa_future.pem");
    let r = verify_signature_timestamp(&s, &t, 4711, &ca(&p), None, None, &[]);
    assert!(!r.verified());
    assert!(r.gen_time_utc.is_none());
}
