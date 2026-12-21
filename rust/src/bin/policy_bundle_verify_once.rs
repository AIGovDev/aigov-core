//! Interop helper: verify a hybrid-v1 policy bundle against a trust-layer trust file.
//! Usage: `policy_bundle_verify_once BUNDLE.json TRUST.json`. Prints `ok` (exit 0) or the refusal (exit 1).

use aigov_audit::contracts::AIGovPolicyV1;
use aigov_audit::crypto_trust::load_trust;
use aigov_audit::policy_signing::verify_hybrid_policy;
use chrono::Utc;
use std::process::ExitCode;

fn read_json(path: &str) -> Result<serde_json::Value, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("read {path}: {}", e.kind()))?;
    serde_json::from_str(&text).map_err(|e| format!("invalid JSON in {path}: {e}"))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [bundle_path, trust_path] = args.as_slice() else {
        eprintln!("usage: policy_bundle_verify_once BUNDLE.json TRUST.json");
        return ExitCode::from(2);
    };
    let outcome = (|| -> Result<(), String> {
        let raw = read_json(bundle_path)?;
        let trust = load_trust(&read_json(trust_path)?)
            .map_err(|e| format!("trust file refused: {}", e.reason.as_str()))?;
        let policy: AIGovPolicyV1 =
            serde_json::from_value(raw.clone()).map_err(|e| format!("policy parse: {e}"))?;
        verify_hybrid_policy(&trust, &raw, &policy, Utc::now())
    })();
    match outcome {
        Ok(()) => {
            println!("ok");
            ExitCode::SUCCESS
        }
        Err(refusal) => {
            eprintln!("{refusal}");
            ExitCode::from(1)
        }
    }
}
