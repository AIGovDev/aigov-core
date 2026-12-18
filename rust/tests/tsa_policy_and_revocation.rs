//! TSA policy OID and TSA certificate revocation from explicit CRL data. Mirrors
//! python/tests/test_tsa_policy_and_revocation.py. The PKI is a local fixture, not a trust root.

use aigov_audit::rfc3161::{
    build_timestamp_request, signature_imprint, verify_signature_timestamp, TimestampResult,
    POLICY_MATCHED, POLICY_MISMATCHED, POLICY_NOT_CONFIGURED, REVOCATION_NOT_REVOKED,
    REVOCATION_REVOKED, REVOCATION_UNKNOWN, TRUST_NOT_VERIFIED, TRUST_PARTIAL, TRUST_REJECTED,
    TRUST_VERIFIED,
};
use base64::Engine;
use std::path::{Path, PathBuf};
use std::process::Command;

const POLICY: &str = "1.2.3.4.5";
const OTHER_POLICY: &str = "9.9.9.9";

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

struct Pki {
    dir: tempfile::TempDir,
}

impl Pki {
    fn new() -> Self {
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
        std::fs::write(d.join("index.txt"), "").unwrap();
        std::fs::write(d.join("crlnumber"), "1000\n").unwrap();
        std::fs::write(d.join("serial"), "01\n").unwrap();
        std::fs::write(d.join("ca.cnf"), "[ ca ]\ndefault_ca = CA_default\n[ CA_default ]\ndir = ./\ndatabase = ./index.txt\nnew_certs_dir = ./\ncrlnumber = ./crlnumber\nserial = ./serial\ndefault_md = sha256\ndefault_crl_days = 1\nunique_subject = no\npolicy = policy_any\n[ policy_any ]\ncommonName = supplied\n").unwrap();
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
        std::fs::write(d.join("tsa.cnf"), format!("[ tsa ]\ndefault_tsa = c1\n\n[ c1 ]\ndir = ./\ndefault_policy = {POLICY}\ndigests = sha256\naccuracy = secs:1\nordering = no\ntsa_name = yes\ness_cert_id_alg = sha256\nsigner_digest = sha256\ncrypto_device = builtin\nserial = ./tsa_serial\n")).unwrap();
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
        Pki { dir }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn revoke_tsa(&self) {
        run(
            self.path(),
            &[
                "ca", "-config", "ca.cnf", "-cert", "ca.pem", "-keyfile", "ca.key", "-revoke",
                "tsa.pem",
            ],
        );
    }

    fn crl(&self, name: &str) -> PathBuf {
        run(
            self.path(),
            &[
                "ca", "-config", "ca.cnf", "-cert", "ca.pem", "-keyfile", "ca.key", "-gencrl",
                "-out", name,
            ],
        );
        self.path().join(name)
    }

    fn token(&self, sig_b64: &str, nonce: u64) -> String {
        let sig = base64::engine::general_purpose::STANDARD
            .decode(sig_b64)
            .unwrap();
        let req = build_timestamp_request(&signature_imprint(&sig), nonce).unwrap();
        std::fs::write(self.path().join("t.tsq"), &req).unwrap();
        run(
            self.path(),
            &[
                "ts",
                "-reply",
                "-config",
                "tsa.cnf",
                "-queryfile",
                "t.tsq",
                "-signer",
                "tsa.pem",
                "-inkey",
                "tsa.key",
                "-chain",
                "ca.pem",
                "-out",
                "t.tsr",
            ],
        );
        base64::engine::general_purpose::STANDARD
            .encode(std::fs::read(self.path().join("t.tsr")).unwrap())
    }

    fn ca(&self) -> PathBuf {
        self.path().join("ca.pem")
    }
}

fn sig(seed: u8) -> String {
    base64::engine::general_purpose::STANDARD.encode([seed; 64])
}

fn verify(
    p: &Pki,
    s: &str,
    t: &str,
    nonce: u64,
    expected: Option<&str>,
    crls: &[PathBuf],
) -> TimestampResult {
    verify_signature_timestamp(s, t, nonce, &p.ca(), None, expected, crls)
}

#[test]
fn policy_match_with_confirmed_revocation_is_fully_verified() {
    if !openssl_available() {
        return;
    }
    let p = Pki::new();
    let s = sig(1);
    let t = p.token(&s, 101);
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let crl = p.crl("good.crl");
    let r = verify(&p, &s, &t, 101, Some(POLICY), &[crl]);
    assert_eq!(r.policy_status, POLICY_MATCHED);
    assert_eq!(r.revocation_status, REVOCATION_NOT_REVOKED);
    assert_eq!(r.time_trust(), TRUST_VERIFIED);
    assert!(r.verified());
}

#[test]
fn policy_mismatch_rejects_the_time() {
    if !openssl_available() {
        return;
    }
    let p = Pki::new();
    let s = sig(2);
    let t = p.token(&s, 202);
    let r = verify(&p, &s, &t, 202, Some(OTHER_POLICY), &[]);
    assert_eq!(r.policy_status, POLICY_MISMATCHED);
    assert_eq!(r.time_trust(), TRUST_REJECTED);
    assert!(!r.verified());
}

#[test]
fn without_expected_policy_the_policy_is_not_claimed() {
    if !openssl_available() {
        return;
    }
    let p = Pki::new();
    let s = sig(3);
    let t = p.token(&s, 303);
    let r = verify(&p, &s, &t, 303, None, &[]);
    assert_eq!(r.policy_status, POLICY_NOT_CONFIGURED);
    assert_eq!(r.time_trust(), TRUST_PARTIAL);
    assert!(r.reason.contains("not checked"));
}

#[test]
fn certificate_revoked_before_gen_time_is_rejected() {
    if !openssl_available() {
        return;
    }
    let p = Pki::new();
    p.revoke_tsa();
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let s = sig(4);
    let t = p.token(&s, 404);
    let crl = p.crl("revoked.crl");
    let r = verify(&p, &s, &t, 404, None, &[crl]);
    assert_eq!(r.revocation_status, REVOCATION_REVOKED);
    assert_eq!(r.time_trust(), TRUST_REJECTED);
    assert!(!r.verified());
}

#[test]
fn certificate_revoked_only_after_gen_time_is_not_revoked_at_gen_time() {
    if !openssl_available() {
        return;
    }
    let p = Pki::new();
    let s = sig(5);
    let t = p.token(&s, 505);
    std::thread::sleep(std::time::Duration::from_millis(1100));
    p.revoke_tsa();
    let crl = p.crl("later.crl");
    let r = verify(&p, &s, &t, 505, Some(POLICY), &[crl]);
    assert_eq!(r.revocation_status, REVOCATION_NOT_REVOKED);
    assert_eq!(r.time_trust(), TRUST_VERIFIED);
}

#[test]
fn missing_revocation_data_gives_unknown_not_full_trust() {
    if !openssl_available() {
        return;
    }
    let p = Pki::new();
    let s = sig(6);
    let t = p.token(&s, 606);
    let r = verify(&p, &s, &t, 606, Some(POLICY), &[]);
    assert_eq!(r.revocation_status, REVOCATION_UNKNOWN);
    assert_eq!(r.time_trust(), TRUST_PARTIAL);
    assert!(r.reason.contains("no revocation data"));
}

#[test]
fn stale_crl_issued_before_gen_time_gives_unknown() {
    if !openssl_available() {
        return;
    }
    let p = Pki::new();
    let stale = p.crl("stale.crl");
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let s = sig(7);
    let t = p.token(&s, 707);
    let r = verify(&p, &s, &t, 707, Some(POLICY), &[stale]);
    assert_eq!(r.revocation_status, REVOCATION_UNKNOWN);
    assert_eq!(r.time_trust(), TRUST_PARTIAL);
}

#[test]
fn crl_from_another_ca_gives_no_trust() {
    if !openssl_available() {
        return;
    }
    let p = Pki::new();
    let s = sig(8);
    let t = p.token(&s, 808);
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let crl = p.crl("ok.crl");
    // The token itself fails against the other CA, so nothing is trusted.
    let r = verify_signature_timestamp(
        &s,
        &t,
        808,
        &p.path().join("other.pem"),
        None,
        Some(POLICY),
        &[crl],
    );
    assert!(!r.verified());
    assert_eq!(r.time_trust(), TRUST_NOT_VERIFIED);
}

#[test]
fn unverifiable_crl_gives_unknown() {
    if !openssl_available() {
        return;
    }
    let p = Pki::new();
    let s = sig(9);
    let t = p.token(&s, 909);
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let crl = p.crl("bad.crl");
    let text = std::fs::read_to_string(&crl)
        .unwrap()
        .replace("-----END X509 CRL-----", "");
    let bad = p.path().join("tampered.crl");
    std::fs::write(&bad, text).unwrap();
    let r = verify(&p, &s, &t, 909, Some(POLICY), &[bad]);
    assert_eq!(r.revocation_status, REVOCATION_UNKNOWN);
    assert_eq!(r.time_trust(), TRUST_PARTIAL);
}

#[test]
fn archival_status_vocabulary_matches_the_trust_level() {
    use aigov_audit::policy_signing::archival_status;
    use chrono::{TimeZone, Utc};
    let t = Utc.with_ymd_and_hms(2026, 12, 4, 0, 0, 0).unwrap();
    assert_eq!(
        archival_status(false, false, None, None, None, "none"),
        "invalid"
    );
    assert_eq!(
        archival_status(true, false, Some(t), None, Some("active"), "rejected"),
        "timestamp_rejected"
    );
    assert_eq!(
        archival_status(
            true,
            false,
            Some(t),
            None,
            Some("active"),
            "partially_verified"
        ),
        "signature_valid_time_partially_verified"
    );
    assert_eq!(
        archival_status(true, false, Some(t), None, Some("active"), "verified"),
        "signature_valid_time_verified"
    );
    assert_eq!(
        archival_status(true, true, None, None, None, "none"),
        "key_revoked_time_unverified"
    );
    assert_eq!(
        archival_status(true, false, None, None, None, "none"),
        "signature_valid_time_unverified"
    );
}
