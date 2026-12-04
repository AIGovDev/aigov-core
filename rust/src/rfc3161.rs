//! RFC 3161 trusted timestamps over a signature value. Same contract as `python/aigov_py/rfc3161.py`.
//!
//! - The request (TimeStampReq, DER) is built here: SHA-256 imprint of the raw signature bytes,
//!   a nonce, certReq TRUE.
//! - A TimeStampResp is verified with the OpenSSL CLI (`openssl ts -verify`) against a CA file the
//!   operator configures. OpenSSL checks the TSA signature, the chain, the timeStamping purpose,
//!   the imprint and the nonce. Using the same verifier as the Python implementation avoids a
//!   hand-written X.509/CMS validator and adds no crate dependency.
//! - `genTime` is read only after verification succeeds. The signer's `created_at_utc` is never a
//!   time source here.
//! - No TSA endpoint or trust root is chosen by this module. `request_timestamp` accepts only
//!   `https://` URLs supplied by the operator.

use base64::Engine;
use chrono::{DateTime, NaiveDateTime, Utc};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::process::Command;

pub const STATUS_VERIFIED: &str = "verified";
pub const STATUS_NOT_VERIFIED: &str = "not_verified";

/// OID 2.16.840.1.101.3.4.2.1 (sha256), value bytes only.
const SHA256_OID_VALUE: [u8; 9] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimestampResult {
    pub status: &'static str,
    pub gen_time_utc: Option<DateTime<Utc>>,
    pub reason: String,
}

impl TimestampResult {
    pub fn verified(&self) -> bool {
        self.status == STATUS_VERIFIED
    }

    fn not_verified(reason: impl Into<String>) -> Self {
        TimestampResult {
            status: STATUS_NOT_VERIFIED,
            gen_time_utc: None,
            reason: reason.into(),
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
    let body = [
        integer(1),
        imprint,
        integer(nonce),
        vec![0x01, 0x01, 0xff],
    ]
    .concat();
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

/// Verify a TimeStampResp against the request and an explicitly configured CA file.
pub fn verify_timestamp_response(
    response_der: &[u8],
    request_der: &[u8],
    ca_file: &Path,
    untrusted_file: Option<&Path>,
) -> TimestampResult {
    if !ca_file.is_file() {
        return TimestampResult::not_verified("configured CA file does not exist");
    }
    let dir = match scratch_dir() {
        Ok(d) => d,
        Err(e) => return TimestampResult::not_verified(e),
    };
    let result = verify_in_dir(&dir, response_der, request_der, ca_file, untrusted_file);
    let _ = std::fs::remove_dir_all(&dir);
    result
}

fn verify_in_dir(
    dir: &Path,
    response_der: &[u8],
    request_der: &[u8],
    ca_file: &Path,
    untrusted_file: Option<&Path>,
) -> TimestampResult {
    let q = dir.join("req.tsq");
    let r = dir.join("resp.tsr");
    if std::fs::write(&q, request_der).is_err() || std::fs::write(&r, response_der).is_err() {
        return TimestampResult::not_verified("could not write scratch files");
    }
    // genTime comes from the TSA-signed TSTInfo. It is read first so that the chain can be checked at
    // that time (`-attime`), not at the current time: a token issued while the TSA certificate was valid
    // stays verifiable after that certificate expires. Same rule as the Python implementation.
    let shown = match Command::new("openssl").args(["ts", "-reply", "-in"]).arg(&r).arg("-text").output() {
        Ok(o) => String::from_utf8_lossy(&o.stdout).to_string(),
        Err(_) => return TimestampResult::not_verified("openssl not available: cannot read genTime"),
    };
    let gen = match parse_gen_time(&shown) {
        Some(t) => t,
        None => return TimestampResult::not_verified("verified token has no readable genTime"),
    };
    let mut cmd = Command::new("openssl");
    cmd.args(["ts", "-verify", "-in"])
        .arg(&r)
        .arg("-queryfile")
        .arg(&q)
        .arg("-CAfile")
        .arg(ca_file)
        .arg("-attime")
        .arg(gen.timestamp().to_string());
    if let Some(u) = untrusted_file {
        cmd.arg("-untrusted").arg(u);
    }
    let out = match cmd.output() {
        Ok(o) => o,
        Err(_) => return TimestampResult::not_verified("openssl not available: cannot verify TSA signature"),
    };
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if !out.status.success() || !text.contains("Verification: OK") {
        return TimestampResult::not_verified(
            "TSA response did not verify against the configured CA at its genTime",
        );
    }
    TimestampResult {
        status: STATUS_VERIFIED,
        gen_time_utc: Some(gen),
        reason: "TSA token verified against configured CA at its genTime".to_string(),
    }
}

/// Parse the `Time stamp:` line printed by `openssl ts -reply -text` (e.g. "Dec  3 16:59:01 2026 GMT").
pub fn parse_gen_time(text: &str) -> Option<DateTime<Utc>> {
    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("Time stamp:") {
            let normalized = rest.split_whitespace().collect::<Vec<_>>().join(" ");
            let raw = normalized.strip_suffix(" GMT").unwrap_or(&normalized);
            return NaiveDateTime::parse_from_str(raw, "%b %d %H:%M:%S %Y")
                .ok()
                .map(|n| n.and_utc());
        }
    }
    None
}

/// Verify that a TSA token covers this signature's imprint, the stored nonce, and the configured CA.
pub fn verify_signature_timestamp(
    signature_value_b64: &str,
    token_b64: &str,
    nonce: u64,
    ca_file: &Path,
    untrusted_file: Option<&Path>,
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
    verify_timestamp_response(&response, &request, ca_file, untrusted_file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_has_expected_structure_for_small_nonce() {
        let d = [0u8; 32];
        let der = build_timestamp_request(&d, 1).unwrap();
        assert_eq!(der[0], 0x30);
        // version INTEGER 1 follows the outer SEQUENCE header
        assert_eq!(&der[2..5], &[0x02, 0x01, 0x01]);
        // certReq TRUE ends the request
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
    fn plain_http_is_refused_before_any_connection() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let err = rt.block_on(request_timestamp("http://tsa.example.invalid/", &[0x30, 0x00])).unwrap_err();
        assert!(err.contains("https"));
    }
}
