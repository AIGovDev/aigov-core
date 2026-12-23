//! Interoperability helper for the Cryptographic Trust Layer. Used by the Python test suite to check that
//! envelopes signed by one implementation verify in the other.
//!
//! `verify REQUEST.json` prints the reason (exit 0). `sign REQUEST.json` prints the envelope (exit 0),
//! or prints the refusal reason on stderr and exits 1. Requests are JSON; seeds are base64 of 32 bytes.

use aigov_audit::crypto_trust::{
    load_trust, sign_envelope, verify_envelope_with_key_time, SignRequest,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{DateTime, Utc};
use serde_json::Value;
use std::process::ExitCode;

const USAGE: &str = "verify REQUEST.json | sign REQUEST.json";

fn field<'a>(req: &'a Value, name: &str) -> Result<&'a Value, String> {
    req.get(name).ok_or_else(|| format!("missing field {name}"))
}

fn seed(req: &Value, name: &str) -> Result<[u8; 32], String> {
    let raw = STANDARD
        .decode(field(req, name)?.as_str().ok_or("seed must be a string")?)
        .map_err(|_| format!("{name} is not base64"))?;
    raw.try_into()
        .map_err(|_| format!("{name} must be 32 bytes"))
}

fn time(req: &Value, name: &str) -> Result<DateTime<Utc>, String> {
    let s = field(req, name)?.as_str().ok_or("time must be a string")?;
    DateTime::parse_from_rfc3339(s)
        .map(|t| t.with_timezone(&Utc))
        .map_err(|_| format!("{name} is not RFC 3339"))
}

fn run(args: &[String]) -> Result<ExitCode, String> {
    let [mode, path] = args else {
        return Err(USAGE.to_string());
    };
    let text = std::fs::read_to_string(path).map_err(|e| format!("read request: {}", e.kind()))?;
    let req: Value = serde_json::from_str(&text).map_err(|e| format!("invalid JSON: {e}"))?;
    let trust = load_trust(field(&req, "trust")?).map_err(|e| e.reason.as_str().to_string())?;
    let now = time(&req, "now")?;
    let bundle = req.get("policy_bundle_digest").and_then(Value::as_str);
    match mode.as_str() {
        "verify" => {
            let allowed: Vec<String> = field(&req, "allowed_profiles")?
                .as_array()
                .ok_or("allowed_profiles must be a list")?
                .iter()
                .map(|v| v.as_str().unwrap_or_default().to_string())
                .collect();
            let allowed: Vec<&str> = allowed.iter().map(String::as_str).collect();
            // Optional runtime mode: the key window is judged at this time instead of the creation time.
            let key_time = match req.get("key_time") {
                None | Some(Value::Null) => None,
                Some(_) => Some(time(&req, "key_time")?),
            };
            let reason = verify_envelope_with_key_time(
                field(&req, "envelope")?,
                field(&req, "payload")?,
                &trust,
                now,
                &allowed,
                bundle,
                key_time,
            );
            println!("{}", reason.as_str());
            Ok(ExitCode::SUCCESS)
        }
        "sign" => {
            let expires = req.get("expires_at_utc").and_then(Value::as_str);
            let ed = seed(&req, "ed25519_seed_base64")?;
            let ml = seed(&req, "ml_dsa_65_seed_base64")?;
            let s = |name: &str| -> Result<String, String> {
                Ok(field(&req, name)?
                    .as_str()
                    .ok_or(format!("{name} must be a string"))?
                    .to_string())
            };
            let (purpose, issuer, signer, created, profile) = (
                s("purpose")?,
                s("issuer_id")?,
                s("signer")?,
                s("created_at_utc")?,
                s("profile")?,
            );
            let payload = field(&req, "payload")?;
            let result = sign_envelope(&SignRequest {
                purpose: &purpose,
                issuer_id: &issuer,
                signer: &signer,
                created_at_utc: &created,
                expires_at_utc: expires,
                payload,
                ed25519_seed: &ed,
                ml_dsa_65_seed: &ml,
                trust: &trust,
                now,
                profile: &profile,
                policy_bundle_digest: bundle,
            });
            match result {
                Ok(envelope) => {
                    println!(
                        "{}",
                        serde_json::to_string(&envelope).map_err(|e| e.to_string())?
                    );
                    Ok(ExitCode::SUCCESS)
                }
                Err(e) => {
                    eprintln!("{}", e.reason.as_str());
                    Ok(ExitCode::from(1))
                }
            }
        }
        _ => Err(USAGE.to_string()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => code,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::from(2)
        }
    }
}
