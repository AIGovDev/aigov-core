//! The independent witness, as a command (docs/operations/witness-runbook.md). Runs on the witness host only.
//!
//! Usage:
//!   witness_once submit --store STORE.jsonl --chain CHAIN.json --operator-trust OPS.json --witness-trust W.json \
//!       --witness-seed SEED.txt --witness-id ID --at RFC3339
//!   witness_once verify --store STORE.jsonl --operator-trust OPS.json --witness-trust W.json --at RFC3339
//!   witness_once require --store STORE.jsonl --operator-trust OPS.json --witness-trust W.json --checkpoint CP.json --at RFC3339
//!
//! CHAIN.json is an array of {envelope, payload} checkpoints. SEED.txt holds two lines of hex: the 32-byte Ed25519 seed and the
//! 32-byte ML-DSA-65 seed. It must not be readable by group or others. Exit: 0 accepted, 1 refused (fail closed), 2 usage.
//! The report is JSON on stdout.

use aigov_audit::crypto_trust::{load_trust, TrustStore};
use aigov_audit::ledger_checkpoint::{Checkpoint, CheckpointSigner};
use aigov_audit::witness::{require_witnessed, verify_receipts, SubmitOutcome, WitnessStore};
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::process::ExitCode;

fn usage(msg: &str) -> ExitCode {
    eprintln!("error: {msg}");
    eprintln!("usage: witness_once submit|verify|require --store S --operator-trust O --witness-trust W --at RFC3339 [...]");
    ExitCode::from(2)
}

fn refused(reason: String) -> ExitCode {
    println!(
        "{}",
        json!({"schema": "aigov.witness_report.v1", "verdict": "refused", "reason": reason})
    );
    ExitCode::from(1)
}

fn flags(args: &[String]) -> Result<HashMap<String, String>, String> {
    let mut m = HashMap::new();
    let mut i = 0;
    while i < args.len() {
        let k = args[i]
            .strip_prefix("--")
            .ok_or_else(|| format!("expected a flag, got {}", args[i]))?;
        let v = args
            .get(i + 1)
            .ok_or_else(|| format!("--{k} needs a value"))?;
        m.insert(k.to_string(), v.clone());
        i += 2;
    }
    Ok(m)
}

fn read_json(path: &str) -> Result<Value, String> {
    serde_json::from_str(&fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?)
        .map_err(|e| format!("{path}: {e}"))
}

fn trust(path: &str) -> Result<TrustStore, String> {
    load_trust(&read_json(path)?).map_err(|e| format!("{path}: {}", e.reason.as_str()))
}

/// The seed file must be private: owner-only permissions.
fn read_seeds(path: &str) -> Result<([u8; 32], [u8; 32]), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(path)
            .map_err(|e| format!("{path}: {e}"))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            return Err(format!(
                "{path}: the seed file must not be readable by group or others"
            ));
        }
    }
    let text = fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let mut lines = text.lines();
    let mut next = || -> Result<[u8; 32], String> {
        let hex = lines.next().ok_or("seed file needs two lines")?.trim();
        let bytes = hex::decode(hex).map_err(|e| format!("seed: {e}"))?;
        bytes
            .try_into()
            .map_err(|_| "each seed must be 32 bytes".to_string())
    };
    Ok((next()?, next()?))
}

fn time(s: &str) -> Result<DateTime<Utc>, String> {
    s.parse::<DateTime<Utc>>().map_err(|e| format!("{s}: {e}"))
}

fn run(cmd: &str, f: &HashMap<String, String>) -> Result<ExitCode, String> {
    let get = |k: &str| f.get(k).cloned().ok_or_else(|| format!("missing --{k}"));
    let store = WitnessStore::open(std::path::Path::new(&get("store")?))?;
    let op = trust(&get("operator-trust")?)?;
    let wt = trust(&get("witness-trust")?)?;
    let at = time(&get("at")?)?;
    match cmd {
        "submit" => {
            let (ed, ml) = read_seeds(&get("witness-seed")?)?;
            let chain: Vec<Checkpoint> = read_json(&get("chain")?)?
                .as_array()
                .ok_or("chain must be a JSON array")?
                .iter()
                .map(|c| Checkpoint {
                    envelope: c["envelope"].clone(),
                    payload: c["payload"].clone(),
                })
                .collect();
            let witnessed_at = at.format("%Y-%m-%dT%H:%M:%SZ").to_string();
            let signer = CheckpointSigner {
                issuer_id: "witness",
                signer: "witness",
                created_at_utc: &witnessed_at,
                ed25519_seed: &ed,
                ml_dsa_65_seed: &ml,
                trust: &wt,
                now: at,
            };
            match store.submit(
                &chain,
                &op,
                &signer,
                (&get("witness-id")?, &witnessed_at),
                at,
                at,
            ) {
                Ok((outcome, rec)) => {
                    println!(
                        "{}",
                        json!({
                            "schema": "aigov.witness_report.v1",
                            "verdict": "accepted",
                            "outcome": match outcome { SubmitOutcome::Issued => "issued", SubmitOutcome::AlreadyWitnessed => "already_witnessed" },
                            "receipt": rec.anchor,
                            "recovered_partial_line": store.recovered_partial_line,
                        })
                    );
                    Ok(ExitCode::SUCCESS)
                }
                Err(e) => Ok(refused(e)),
            }
        }
        "verify" => {
            let records = store.load()?;
            match verify_receipts(&records, &wt, &op, at, at) {
                Ok(v) => {
                    println!(
                        "{}",
                        json!({"schema": "aigov.witness_report.v1", "verdict": "valid", "receipts": v.receipts, "head_checkpoint_sequence": v.head_checkpoint_sequence, "head_record_count": v.head_record_count})
                    );
                    Ok(ExitCode::SUCCESS)
                }
                Err(e) => Ok(refused(e)),
            }
        }
        "require" => {
            let records = store.load()?;
            let cp = read_json(&get("checkpoint")?)?;
            let payload = if cp["payload"].is_object() {
                cp["payload"].clone()
            } else {
                cp
            };
            match verify_receipts(&records, &wt, &op, at, at)
                .and_then(|_| require_witnessed(&records, &payload))
            {
                Ok(()) => {
                    println!(
                        "{}",
                        json!({"schema": "aigov.witness_report.v1", "verdict": "witnessed"})
                    );
                    Ok(ExitCode::SUCCESS)
                }
                Err(e) => Ok(refused(e)),
            }
        }
        other => Err(format!("unknown command {other}")),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some((cmd, rest)) = args.split_first() else {
        return usage("missing command");
    };
    let f = match flags(rest) {
        Ok(f) => f,
        Err(e) => return usage(&e),
    };
    match run(cmd, &f) {
        Ok(code) => code,
        Err(e) => usage(&e),
    }
}
