//! Portable offline verification of an evidence manifest (Phase 3, step 6).
//!
//! Reads files only. It needs no database, no ledger and no runtime. It checks, in order:
//! 1. the checkpoint chain's structure and signatures (`verify_checkpoint_links`);
//! 2. the registry snapshot chain against the administrator root (`verify_snapshot_chain`);
//! 3. the manifest against the evidence bytes, the checkpoint chain and the snapshot chain (`verify_manifest`).
//!
//! Usage:
//!   evidence_verify_offline --manifest M.json --checkpoints C.json --snapshots S.json \
//!       --trust T.json --admin-trust A.json --at RFC3339 [--key-time RFC3339] \
//!       [--evidence NAME=PATH ...]
//!
//! Exit codes: 0 valid, 1 refused, 2 usage or input error. The report is printed as JSON on stdout.
//!
//! What this does not check: the ledger itself (no ledger is present), the policy database, and the authenticity of the
//! trust roots and of `--at`. Those are inputs the verifier must obtain from a source it trusts.

use aigov_audit::crypto_trust::load_trust;
use aigov_audit::evidence_manifest::{verify_manifest, SignedManifest};
use aigov_audit::ledger_checkpoint::{verify_checkpoint_links, Checkpoint};
use aigov_audit::registry_snapshot::{verify_snapshot_chain, Snapshot};
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use std::fs;
use std::process::ExitCode;

fn usage(msg: &str) -> ExitCode {
    eprintln!("error: {msg}");
    eprintln!("usage: evidence_verify_offline --manifest M.json --checkpoints C.json --snapshots S.json --trust T.json --admin-trust A.json --at RFC3339 [--key-time RFC3339] [--evidence NAME=PATH ...]");
    ExitCode::from(2)
}

fn read_json(path: &str) -> Result<Value, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    serde_json::from_str(&text).map_err(|e| format!("{path}: {e}"))
}

fn time(s: &str) -> Result<DateTime<Utc>, String> {
    s.parse::<DateTime<Utc>>().map_err(|e| format!("{s}: {e}"))
}

fn refused(stage: &str, reason: String) -> ExitCode {
    println!(
        "{}",
        json!({"schema": "aigov.offline_verification.v1", "verdict": "refused", "stage": stage, "reason": reason})
    );
    ExitCode::from(1)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut manifest = None;
    let mut checkpoints = None;
    let mut snapshots = None;
    let mut trust = None;
    let mut admin_trust = None;
    let mut at = None;
    let mut key_time = None;
    let mut evidence_args: Vec<(String, String)> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        let value = match args.get(i + 1) {
            Some(v) => v.clone(),
            None => return usage(&format!("{flag} needs a value")),
        };
        match flag {
            "--manifest" => manifest = Some(value),
            "--checkpoints" => checkpoints = Some(value),
            "--snapshots" => snapshots = Some(value),
            "--trust" => trust = Some(value),
            "--admin-trust" => admin_trust = Some(value),
            "--at" => at = Some(value),
            "--key-time" => key_time = Some(value),
            "--evidence" => match value.split_once('=') {
                Some((n, p)) if !n.is_empty() => evidence_args.push((n.to_string(), p.to_string())),
                _ => return usage("--evidence expects NAME=PATH"),
            },
            other => return usage(&format!("unknown flag {other}")),
        }
        i += 2;
    }
    let (
        Some(manifest),
        Some(checkpoints),
        Some(snapshots),
        Some(trust),
        Some(admin_trust),
        Some(at),
    ) = (manifest, checkpoints, snapshots, trust, admin_trust, at)
    else {
        return usage("missing a required flag");
    };
    let now = match time(&at) {
        Ok(t) => t,
        Err(e) => return usage(&e),
    };
    let key_time = match key_time.as_deref().map(time).transpose() {
        Ok(t) => t.unwrap_or(now),
        Err(e) => return usage(&e),
    };

    // Inputs.
    let load = || -> Result<(SignedManifest, Vec<Checkpoint>, Vec<Snapshot>, _, _), String> {
        let m = read_json(&manifest)?;
        let manifest = SignedManifest {
            envelope: m["envelope"].clone(),
            payload: m["payload"].clone(),
        };
        let cps = read_json(&checkpoints)?
            .as_array()
            .ok_or("checkpoints must be a JSON array")?
            .iter()
            .map(|c| Checkpoint {
                envelope: c["envelope"].clone(),
                payload: c["payload"].clone(),
            })
            .collect();
        let snaps = read_json(&snapshots)?
            .as_array()
            .ok_or("snapshots must be a JSON array")?
            .iter()
            .map(|s| Snapshot {
                envelope: s["envelope"].clone(),
                payload: s["payload"].clone(),
                registry: s["registry"].clone(),
            })
            .collect();
        let t =
            load_trust(&read_json(&trust)?).map_err(|e| format!("trust: {}", e.reason.as_str()))?;
        let a = load_trust(&read_json(&admin_trust)?)
            .map_err(|e| format!("admin trust: {}", e.reason.as_str()))?;
        Ok((manifest, cps, snaps, t, a))
    };
    let (m, cps, snaps, t, a) = match load() {
        Ok(x) => x,
        Err(e) => return usage(&e),
    };
    let mut evidence: Vec<(String, Vec<u8>)> = Vec::new();
    for (name, path) in &evidence_args {
        match fs::read(path) {
            Ok(b) => evidence.push((name.clone(), b)),
            Err(e) => return usage(&format!("evidence {name}: {path}: {e}")),
        }
    }
    let evidence_refs: Vec<(&str, &[u8])> = evidence
        .iter()
        .map(|(n, b)| (n.as_str(), b.as_slice()))
        .collect();

    // 1. Checkpoint chain structure and signatures.
    let (last_count, ledger_id) = match verify_checkpoint_links(&cps, &t, now, key_time) {
        Ok(x) => x,
        Err(e) => return refused("checkpoints", e),
    };
    // 2. Snapshot chain against the administrator root.
    let snap_head = match verify_snapshot_chain(&snaps, &a, now, key_time) {
        Ok(v) => v.head_sequence,
        Err(e) => return refused("snapshots", e),
    };
    // 3. Manifest against the evidence, the checkpoint chain and the snapshot chain.
    let verdict = match verify_manifest(&m, &evidence_refs, &cps, &snaps, &t, &a, now, key_time) {
        Ok(v) => v,
        Err(e) => return refused("manifest", e),
    };
    println!(
        "{}",
        json!({
            "schema": "aigov.offline_verification.v1",
            "verdict": "valid",
            "ledger_id": ledger_id,
            "checkpoints": cps.len(),
            "checkpoint_last_record_count": last_count,
            "snapshots": snaps.len(),
            "snapshot_head_sequence": snap_head,
            "evidence_items": verdict.items,
            "policy_revisions": verdict.policy_revisions,
            "verified_at_utc": now.to_rfc3339(),
            "key_time_utc": key_time.to_rfc3339(),
            "not_checked": ["ledger contents", "policy database", "trust root authenticity", "verification time authenticity"],
        })
    );
    ExitCode::SUCCESS
}
