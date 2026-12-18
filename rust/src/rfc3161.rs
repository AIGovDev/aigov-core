//! RFC 3161 trusted timestamps over a signature value. Same contract and semantics as
//! `python/aigov_py/rfc3161.py`.
//!
//! - The request (TimeStampReq, DER) is built here: SHA-256 imprint of the raw signature bytes, a nonce,
//!   certReq TRUE. Byte-identical to Python (shared fixture).
//! - Token chain, imprint and nonce: `openssl ts -verify` against the operator's CA file, with
//!   `-attime` set to the token's genTime, so the TSA certificate is checked when it was valid.
//! - Policy: the TSTInfo policy OID is compared with `expected_policy_oid` when configured. Without it the
//!   policy is `not_configured`; nothing claims a policy was verified.
//! - Revocation of the TSA signing certificate: from operator-supplied PEM CRLs, each verified against the
//!   CA with `openssl crl`. A CRL covers genTime only if its Last Update is at or after genTime. A listed
//!   serial with a revocation date at or before genTime means revoked. Otherwise `unknown`. OCSP is not
//!   implemented.
//! - Trust levels: `verified` (policy matched and not revoked), `partially_verified` (token ok, policy not
//!   checked or revocation unknown), `rejected` (revoked at genTime, or policy mismatch), `not_verified`.
//! - genTime is read from the TSA-signed TSTInfo. The signer's `created_at_utc` is never a time source.
//! - No TSA endpoint, CA, CRL source, or policy is chosen here. `request_timestamp` accepts only `https://`.

use base64::Engine;
use chrono::{DateTime, NaiveDateTime, Utc};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::process::Command;

pub const STATUS_VERIFIED: &str = "verified";
pub const STATUS_NOT_VERIFIED: &str = "not_verified";

pub const POLICY_MATCHED: &str = "matched";
pub const POLICY_MISMATCHED: &str = "mismatched";
pub const POLICY_NOT_CONFIGURED: &str = "not_configured";
pub const POLICY_NOT_CHECKED: &str = "not_checked";

pub const REVOCATION_NOT_REVOKED: &str = "not_revoked";
pub const REVOCATION_REVOKED: &str = "revoked";
pub const REVOCATION_UNKNOWN: &str = "unknown";
pub const REVOCATION_NOT_CHECKED: &str = "not_checked";

pub const TRUST_VERIFIED: &str = "verified";
pub const TRUST_PARTIAL: &str = "partially_verified";
pub const TRUST_REJECTED: &str = "rejected";
pub const TRUST_NOT_VERIFIED: &str = "not_verified";

/// OID 2.16.840.1.101.3.4.2.1 (sha256), value bytes only.
const SHA256_OID_VALUE: [u8; 9] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimestampResult {
    pub status: &'static str,
    pub gen_time_utc: Option<DateTime<Utc>>,
    pub reason: String,
    pub policy_status: &'static str,
    pub revocation_status: &'static str,
    pub policy_oid: Option<String>,
    pub signer_serial: Option<String>,
}

impl TimestampResult {
    /// Token chain, imprint and nonce verified (independent of policy and revocation).
    pub fn token_verified(&self) -> bool {
        self.status == STATUS_VERIFIED
    }

    pub fn time_trust(&self) -> &'static str {
        if !self.token_verified() {
            return TRUST_NOT_VERIFIED;
        }
        if self.revocation_status == REVOCATION_REVOKED || self.policy_status == POLICY_MISMATCHED {
            return TRUST_REJECTED;
        }
        if self.revocation_status == REVOCATION_NOT_REVOKED && self.policy_status == POLICY_MATCHED
        {
            return TRUST_VERIFIED;
        }
        TRUST_PARTIAL
    }

    /// True when the token may be used as a time source (fully or partially verified).
    pub fn verified(&self) -> bool {
        matches!(self.time_trust(), TRUST_VERIFIED | TRUST_PARTIAL)
    }

    fn not_verified(reason: impl Into<String>) -> Self {
        TimestampResult {
            status: STATUS_NOT_VERIFIED,
            gen_time_utc: None,
            reason: reason.into(),
            policy_status: POLICY_NOT_CHECKED,
            revocation_status: REVOCATION_NOT_CHECKED,
            policy_oid: None,
            signer_serial: None,
        }
    }
}

fn len_bytes(n: usize) -> Vec<u8> {
    if n < 0x80 {
        return vec![n as u8];
    }
    let b = n.to_be_bytes();
    let first = b.iter().position(|x| *x != 0).unwrap_or(b.len() - 1);
    let body = &b[first..];
    let mut out = vec![0x80 | body.len() as u8];
    out.extend_from_slice(body);
    out
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend(len_bytes(content.len()));
    out.extend_from_slice(content);
    out
}

fn integer(value: u64) -> Vec<u8> {
    let b = value.to_be_bytes();
    let first = b.iter().position(|x| *x != 0).unwrap_or(b.len() - 1);
    let mut body = b[first..].to_vec();
    if body[0] & 0x80 != 0 {
        body.insert(0, 0);
    }
    tlv(0x02, &body)
}

/// DER TimeStampReq for a 32-byte SHA-256 digest, with the given nonce and certReq TRUE.
pub fn build_timestamp_request(message_sha256: &[u8], nonce: u64) -> Result<Vec<u8>, String> {
    if message_sha256.len() != 32 {
        return Err("message imprint must be a SHA-256 digest (32 bytes)".to_string());
    }
    let oid = tlv(0x06, &SHA256_OID_VALUE);
    let alg = tlv(0x30, &[oid, vec![0x05, 0x00]].concat());
    let imprint = tlv(0x30, &[alg, tlv(0x04, message_sha256)].concat());
    let body = [integer(1), imprint, integer(nonce), vec![0x01, 0x01, 0xff]].concat();
    Ok(tlv(0x30, &body))
}

/// The imprint the TSA signs: SHA-256 of the raw signature value.
pub fn signature_imprint(signature_bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(signature_bytes).into()
}

/// A fresh nonce (positive, below 2^62) and the request for a signature value (base64).
pub fn new_timestamp_request(signature_value_b64: &str) -> Result<(u64, Vec<u8>), String> {
    let sig = base64::engine::general_purpose::STANDARD
        .decode(signature_value_b64.trim())
        .map_err(|e| format!("invalid signature base64: {e}"))?;
    let nonce = (uuid::Uuid::new_v4().as_u128() as u64 & ((1u64 << 62) - 1)) | 1;
    let request = build_timestamp_request(&signature_imprint(&sig), nonce)?;
    Ok((nonce, request))
}

/// POST a TimeStampReq to an explicitly configured HTTPS TSA URL. Returns the DER response.
pub async fn request_timestamp(tsa_url: &str, request_der: &[u8]) -> Result<Vec<u8>, String> {
    if !tsa_url.starts_with("https://") {
        return Err("TSA URL must be https (explicit operator configuration)".to_string());
    }
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(20))
        .build()
        .map_err(|e| format!("http client: {e}"))?;
    let resp = client
        .post(tsa_url)
        .header("Content-Type", "application/timestamp-query")
        .body(request_der.to_vec())
        .send()
        .await
        .map_err(|e| format!("TSA request failed: {e}"))?
        .error_for_status()
        .map_err(|e| format!("TSA responded with an error: {e}"))?;
    resp.bytes()
        .await
        .map(|b| b.to_vec())
        .map_err(|e| format!("TSA response unreadable: {e}"))
}

fn scratch_dir() -> Result<PathBuf, String> {
    let dir = std::env::temp_dir().join(format!("aigov-rfc3161-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).map_err(|e| format!("scratch directory: {e}"))?;
    Ok(dir)
}

fn run_openssl(args: &[&std::ffi::OsStr]) -> Option<std::process::Output> {
    Command::new("openssl").args(args).output().ok()
}

fn os(s: &str) -> &std::ffi::OsStr {
    std::ffi::OsStr::new(s)
}

/// Times as printed by OpenSSL ("Dec  3 16:59:01 2026 GMT"). Whitespace is normalised first.
pub fn parse_openssl_time(raw: &str) -> Option<DateTime<Utc>> {
    let normalized = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let text = normalized.strip_suffix(" GMT").unwrap_or(&normalized);
    NaiveDateTime::parse_from_str(text, "%b %d %H:%M:%S %Y")
        .ok()
        .map(|n| n.and_utc())
}

/// Value after a label at the start of a trimmed line, e.g. "Time stamp:", "Policy OID:".
fn labelled<'a>(text: &'a str, label: &str) -> Option<&'a str> {
    text.lines()
        .find_map(|l| l.trim().strip_prefix(label).map(|v| v.trim()))
}

/// Parse the `Time stamp:` line printed by `openssl ts -reply -text`.
pub fn parse_gen_time(text: &str) -> Option<DateTime<Utc>> {
    labelled(text, "Time stamp:").and_then(parse_openssl_time)
}

fn normalize_serial(v: &str) -> String {
    let s = v.trim().to_ascii_lowercase();
    let s = s.strip_prefix("0x").unwrap_or(&s);
    let t = s.trim_start_matches('0');
    if t.is_empty() {
        "0".to_string()
    } else {
        t.to_string()
    }
}

/// Serial of the SignerInfo certificate (the TSA signing certificate) in a TimeStampToken.
fn signer_serial(token_der: &Path) -> Option<String> {
    let out = run_openssl(&[
        os("cms"),
        os("-cmsout"),
        os("-print"),
        os("-inform"),
        os("DER"),
        os("-in"),
        token_der.as_os_str(),
    ])?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let mut seen_signer = false;
    for line in text.lines() {
        if line.contains("issuerAndSerialNumber") {
            seen_signer = true;
            continue;
        }
        if seen_signer {
            if let Some(v) = line.split("serialNumber:").nth(1) {
                return Some(normalize_serial(v));
            }
        }
    }
    None
}

/// (revocation_status, detail) from one PEM CRL. Only a CRL that verifies against the CA is used.
fn crl_status(
    crl: &Path,
    ca_file: &Path,
    gen: DateTime<Utc>,
    serial: &str,
) -> (&'static str, String) {
    let name = crl
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let ver = run_openssl(&[
        os("crl"),
        os("-in"),
        crl.as_os_str(),
        os("-CAfile"),
        ca_file.as_os_str(),
        os("-noout"),
    ]);
    let verified = ver.as_ref().is_some_and(|o| {
        o.status.success()
            && format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            )
            .contains("verify OK")
    });
    if !verified {
        return (
            REVOCATION_UNKNOWN,
            format!("CRL {name} does not verify against the configured CA"),
        );
    }
    let text = run_openssl(&[
        os("crl"),
        os("-in"),
        crl.as_os_str(),
        os("-noout"),
        os("-text"),
    ])
    .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
    .unwrap_or_default();
    let last = match labelled(&text, "Last Update:").and_then(parse_openssl_time) {
        Some(t) => t,
        None => {
            return (
                REVOCATION_UNKNOWN,
                format!("CRL {name} has no readable Last Update"),
            )
        }
    };
    let lines: Vec<&str> = text.lines().collect();
    for (i, line) in lines.iter().enumerate() {
        let t = line.trim();
        if let Some(v) = t.strip_prefix("Serial Number:") {
            if normalize_serial(v) == serial {
                let date = lines[i + 1..(i + 4).min(lines.len())]
                    .iter()
                    .find_map(|l| l.trim().strip_prefix("Revocation Date:"));
                let revoked_at = date.and_then(parse_openssl_time);
                return match revoked_at {
                    None => (
                        REVOCATION_UNKNOWN,
                        format!("CRL {name} lists the serial without a readable date"),
                    ),
                    Some(r) if r <= gen => (
                        REVOCATION_REVOKED,
                        format!(
                            "TSA certificate revoked at {}, before genTime",
                            r.to_rfc3339()
                        ),
                    ),
                    Some(_) => (
                        REVOCATION_NOT_REVOKED,
                        "revoked only after genTime".to_string(),
                    ),
                };
            }
        }
    }
    if last >= gen {
        (
            REVOCATION_NOT_REVOKED,
            format!("CRL {name} was issued at or after genTime and does not list the serial"),
        )
    } else {
        (
            REVOCATION_UNKNOWN,
            format!("CRL {name} was issued before genTime (cannot show the state at genTime)"),
        )
    }
}

fn revocation(
    crl_files: &[PathBuf],
    ca_file: &Path,
    gen: DateTime<Utc>,
    serial: Option<&str>,
) -> (&'static str, String) {
    if crl_files.is_empty() {
        return (
            REVOCATION_UNKNOWN,
            "no revocation data configured".to_string(),
        );
    }
    let Some(serial) = serial else {
        return (
            REVOCATION_UNKNOWN,
            "signer serial not found in the token".to_string(),
        );
    };
    let results: Vec<(&'static str, String)> = crl_files
        .iter()
        .map(|f| crl_status(f, ca_file, gen, serial))
        .collect();
    if let Some(r) = results.iter().find(|r| r.0 == REVOCATION_REVOKED) {
        return r.clone();
    }
    if let Some(r) = results.iter().find(|r| r.0 == REVOCATION_NOT_REVOKED) {
        return r.clone();
    }
    results[0].clone()
}

/// Verify a TimeStampResp against the request, an explicitly configured CA, and optional policy and CRLs.
pub fn verify_timestamp_response(
    response_der: &[u8],
    request_der: &[u8],
    ca_file: &Path,
    untrusted_file: Option<&Path>,
    expected_policy_oid: Option<&str>,
    crl_files: &[PathBuf],
) -> TimestampResult {
    if !ca_file.is_file() {
        return TimestampResult::not_verified("configured CA file does not exist");
    }
    let dir = match scratch_dir() {
        Ok(d) => d,
        Err(e) => return TimestampResult::not_verified(e),
    };
    let result = verify_in_dir(
        &dir,
        response_der,
        request_der,
        ca_file,
        untrusted_file,
        expected_policy_oid,
        crl_files,
    );
    let _ = std::fs::remove_dir_all(&dir);
    result
}

#[allow(clippy::too_many_arguments)]
fn verify_in_dir(
    dir: &Path,
    response_der: &[u8],
    request_der: &[u8],
    ca_file: &Path,
    untrusted_file: Option<&Path>,
    expected_policy_oid: Option<&str>,
    crl_files: &[PathBuf],
) -> TimestampResult {
    let q = dir.join("req.tsq");
    let r = dir.join("resp.tsr");
    let tok = dir.join("token.der");
    if std::fs::write(&q, request_der).is_err() || std::fs::write(&r, response_der).is_err() {
        return TimestampResult::not_verified("could not write scratch files");
    }
    // genTime is read from the TSA-signed TSTInfo, then the chain is checked at that time (-attime).
    let shown = match run_openssl(&[
        os("ts"),
        os("-reply"),
        os("-in"),
        r.as_os_str(),
        os("-text"),
    ]) {
        Some(o) => String::from_utf8_lossy(&o.stdout).to_string(),
        None => return TimestampResult::not_verified("openssl not available: cannot read genTime"),
    };
    let gen = match parse_gen_time(&shown) {
        Some(t) => t,
        None => return TimestampResult::not_verified("verified token has no readable genTime"),
    };
    let mut args: Vec<std::ffi::OsString> = vec![
        "ts".into(),
        "-verify".into(),
        "-in".into(),
        r.as_os_str().to_os_string(),
        "-queryfile".into(),
        q.as_os_str().to_os_string(),
        "-CAfile".into(),
        ca_file.as_os_str().to_os_string(),
        "-attime".into(),
        gen.timestamp().to_string().into(),
    ];
    if let Some(u) = untrusted_file {
        args.push("-untrusted".into());
        args.push(u.as_os_str().to_os_string());
    }
    let ok = match Command::new("openssl").args(&args).output() {
        Ok(o) => o,
        Err(_) => {
            return TimestampResult::not_verified(
                "openssl not available: cannot verify TSA signature",
            )
        }
    };
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&ok.stdout),
        String::from_utf8_lossy(&ok.stderr)
    );
    if !ok.status.success() || !text.contains("Verification: OK") {
        return TimestampResult::not_verified(
            "TSA response did not verify against the configured CA at its genTime",
        );
    }
    let policy_oid = labelled(&shown, "Policy OID:")
        .filter(|v| !v.is_empty())
        .map(str::to_string);
    let (policy_status, policy_note) = match expected_policy_oid {
        None => (
            POLICY_NOT_CONFIGURED,
            "no expected TSA policy configured; policy not checked".to_string(),
        ),
        Some(exp) if policy_oid.as_deref() == Some(exp) => (
            POLICY_MATCHED,
            format!("TSA policy {exp} matches the configuration"),
        ),
        Some(exp) => (
            POLICY_MISMATCHED,
            format!(
                "TSA policy {} does not match the configured {exp}",
                policy_oid.clone().unwrap_or_default()
            ),
        ),
    };
    let _ = run_openssl(&[
        os("ts"),
        os("-reply"),
        os("-in"),
        r.as_os_str(),
        os("-token_out"),
        os("-out"),
        tok.as_os_str(),
    ]);
    let serial = if tok.exists() {
        signer_serial(&tok)
    } else {
        None
    };
    let (rev_status, rev_note) = if crl_files.is_empty() {
        (
            REVOCATION_UNKNOWN,
            "no revocation data configured".to_string(),
        )
    } else {
        revocation(crl_files, ca_file, gen, serial.as_deref())
    };
    TimestampResult {
        status: STATUS_VERIFIED,
        gen_time_utc: Some(gen),
        reason: format!("TSA token verified at genTime; {policy_note}; revocation: {rev_note}"),
        policy_status,
        revocation_status: rev_status,
        policy_oid,
        signer_serial: serial,
    }
}

/// Verify that a TSA token covers this signature's imprint and the stored nonce, under the trust config.
pub fn verify_signature_timestamp(
    signature_value_b64: &str,
    token_b64: &str,
    nonce: u64,
    ca_file: &Path,
    untrusted_file: Option<&Path>,
    expected_policy_oid: Option<&str>,
    crl_files: &[PathBuf],
) -> TimestampResult {
    let sig = match base64::engine::general_purpose::STANDARD.decode(signature_value_b64.trim()) {
        Ok(s) => s,
        Err(e) => return TimestampResult::not_verified(format!("timestamp malformed: {e}")),
    };
    let request = match build_timestamp_request(&signature_imprint(&sig), nonce) {
        Ok(r) => r,
        Err(e) => return TimestampResult::not_verified(e),
    };
    let response = match base64::engine::general_purpose::STANDARD.decode(token_b64.trim()) {
        Ok(r) => r,
        Err(e) => return TimestampResult::not_verified(format!("timestamp malformed: {e}")),
    };
    verify_timestamp_response(
        &response,
        &request,
        ca_file,
        untrusted_file,
        expected_policy_oid,
        crl_files,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_has_expected_structure_for_small_nonce() {
        let d = [0u8; 32];
        let der = build_timestamp_request(&d, 1).unwrap();
        assert_eq!(der[0], 0x30);
        assert_eq!(&der[2..5], &[0x02, 0x01, 0x01]);
        assert_eq!(&der[der.len() - 3..], &[0x01, 0x01, 0xff]);
    }

    #[test]
    fn non_canonical_imprint_length_is_refused() {
        assert!(build_timestamp_request(&[0u8; 31], 1).is_err());
    }

    #[test]
    fn gen_time_parses_single_and_double_space_days() {
        let a = parse_gen_time("Time stamp: Dec  3 16:59:01 2026 GMT\n").unwrap();
        assert_eq!(a.to_rfc3339(), "2026-12-03T16:59:01+00:00");
        let b = parse_gen_time("Time stamp: Dec 13 16:59:01 2026 GMT\n").unwrap();
        assert_eq!(b.to_rfc3339(), "2026-12-13T16:59:01+00:00");
        assert!(parse_gen_time("nothing here").is_none());
    }

    #[test]
    fn serial_normalisation_matches_python() {
        assert_eq!(normalize_serial("0x1A9C"), "1a9c");
        assert_eq!(normalize_serial("00FF"), "ff");
        assert_eq!(normalize_serial("0x0"), "0");
    }

    #[test]
    fn plain_http_is_refused_before_any_connection() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let err = rt
            .block_on(request_timestamp(
                "http://tsa.example.invalid/",
                &[0x30, 0x00],
            ))
            .unwrap_err();
        assert!(err.contains("https"));
    }
}
