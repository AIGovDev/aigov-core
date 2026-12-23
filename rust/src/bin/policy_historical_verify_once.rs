//! Historical policy verification. Prints a machine-readable JSON report on stdout.
//!
//! Usage: `policy_historical_verify_once BUNDLE.json TRUST.json` (database from `AIGOV_DATABASE_URL` or `DATABASE_URL`).
//! Exit status: 0 historically valid, 1 refused, 2 unavailable (no recorded acceptance, or inconsistent history),
//! 3 usage or input error. Trust is read from the given registry snapshot; the caller must archive the snapshot that
//! applied, and the report carries its SHA-256 so the snapshot can be matched.

use aigov_audit::contracts::AIGovPolicyV1;
use aigov_audit::crypto_trust::load_trust;
use aigov_audit::db::init_pool_from_env;
use aigov_audit::policy_anchor::history_for_revision;
use aigov_audit::policy_historical::evaluate;
use aigov_audit::policy_watermark::parse_version;
use chrono::Utc;
use sha2::{Digest, Sha256};
use std::process::ExitCode;

fn fail(code: u8, message: impl std::fmt::Display) -> ExitCode {
    eprintln!("{message}");
    ExitCode::from(code)
}

#[tokio::main]
async fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    // Optional: --now RFC3339 evaluates current authorization at a chosen time (audit replay). Default: the clock.
    let mut now = Utc::now();
    if let Some(pos) = args.iter().position(|a| a == "--now") {
        let Some(value) = args.get(pos + 1).cloned() else {
            return fail(3, "--now needs a time");
        };
        now = match chrono::DateTime::parse_from_rfc3339(&value) {
            Ok(t) => t.with_timezone(&Utc),
            Err(_) => return fail(3, "--now must be RFC 3339"),
        };
        args.drain(pos..=pos + 1);
    }
    let [bundle_path, trust_path] = args.as_slice() else {
        return fail(
            3,
            "usage: policy_historical_verify_once [--now RFC3339] BUNDLE.json TRUST.json",
        );
    };
    let bundle_text = match std::fs::read_to_string(bundle_path) {
        Ok(t) => t,
        Err(e) => return fail(3, format!("read bundle: {}", e.kind())),
    };
    let trust_bytes = match std::fs::read(trust_path) {
        Ok(b) => b,
        Err(e) => return fail(3, format!("read trust: {}", e.kind())),
    };
    let raw: serde_json::Value = match serde_json::from_str(&bundle_text) {
        Ok(v) => v,
        Err(e) => return fail(3, format!("bundle is not JSON: {e}")),
    };
    let policy: AIGovPolicyV1 = match serde_json::from_value(raw.clone()) {
        Ok(p) => p,
        Err(e) => return fail(3, format!("bundle does not parse as a policy: {e}")),
    };
    let trust_doc: serde_json::Value = match serde_json::from_slice(&trust_bytes) {
        Ok(v) => v,
        Err(e) => return fail(3, format!("trust is not JSON: {e}")),
    };
    let trust = match load_trust(&trust_doc) {
        Ok(t) => t,
        Err(e) => return fail(3, format!("trust registry refused: {}", e.reason.as_str())),
    };
    let revision = match parse_version(&policy.version) {
        Ok(r) => r,
        Err(e) => return fail(3, format!("bundle version is not a revision: {e}")),
    };
    let pool = match init_pool_from_env().await {
        Ok(p) => p,
        Err(e) => return fail(2, format!("history unavailable: {e}")),
    };
    let history = match history_for_revision(&pool, &policy.policy_id, revision).await {
        Ok(h) => h,
        Err(e) => return fail(2, format!("history unavailable: {e}")),
    };
    let registry_sha = hex::encode(Sha256::digest(&trust_bytes));
    let report = evaluate(
        &policy.policy_id,
        revision,
        &raw,
        &policy,
        &trust,
        &registry_sha,
        &history,
        now,
    );
    println!(
        "{}",
        serde_json::to_string_pretty(&report).expect("report serializes")
    );
    ExitCode::from(report.exit_code())
}
