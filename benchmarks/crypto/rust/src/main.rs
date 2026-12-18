//! Reproducible Rust benchmark for the hybrid (Ed25519 + ML-DSA-65) audit-export envelope.
//!
//! Times `aigov_audit::hybrid_export_signing::{sign_hybrid_export, verify_hybrid_export}` on the committed fixture
//! `contracts/fixtures/interop/rust-signed-export-v3.json`, with the same fixed seeds as the Python benchmark.
//!
//! Run from `benchmarks/crypto/rust`:
//!     cargo run --release --locked -- ../results
use aigov_audit::hybrid_export_signing::{hybrid_public_keys, sign_hybrid_export, verify_hybrid_export, HybridExportTrust};
use chrono::{TimeZone, Utc};
use std::path::PathBuf;
use std::time::Instant;

fn summary(mut samples: Vec<f64>) -> serde_json::Value {
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = samples.len();
    let median = samples[n / 2];
    let p95 = samples[((0.95 * n as f64) as usize).min(n - 1)];
    serde_json::json!({ "median_us": (median * 10.0).round() / 10.0, "p95_us": (p95 * 10.0).round() / 10.0, "n": n })
}

fn time<F: FnMut()>(iterations: usize, mut f: F) -> Vec<f64> {
    (0..iterations)
        .map(|_| {
            let start = Instant::now();
            f();
            start.elapsed().as_secs_f64() * 1e6
        })
        .collect()
}

fn main() {
    let out_dir = PathBuf::from(std::env::args().nth(1).unwrap_or_else(|| "../results".into()));
    let iterations: usize = std::env::var("BENCH_ITERATIONS").ok().and_then(|v| v.parse().ok()).unwrap_or(200);
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let export: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(root.join("contracts/fixtures/interop/rust-signed-export-v3.json")).unwrap(),
    )
    .unwrap();

    let ed: [u8; 32] = core::array::from_fn(|i| i as u8);
    let ml: [u8; 32] = core::array::from_fn(|i| (31 - i) as u8);
    let (ed_pub, ml_pub) = hybrid_public_keys(&ed, &ml).unwrap();
    let trust = HybridExportTrust {
        issuer_id: "bench-issuer".into(),
        ed25519_public_key_base64: ed_pub,
        ml_dsa_65_public_key_base64: ml_pub,
        active_from_utc: "2020-01-01T00:00:00Z".into(),
        active_until_utc: None,
        revoked: false,
    };
    let now = Utc.with_ymd_and_hms(2030, 1, 1, 0, 0, 0).unwrap();
    let created = "2029-12-31T00:00:00Z";
    let record = sign_hybrid_export(&export, &trust, "bench-signer", created, None, &ed, &ml, now).unwrap();
    verify_hybrid_export(&export, &record, &trust, now).unwrap();

    let sign = time(iterations, || {
        sign_hybrid_export(&export, &trust, "bench-signer", created, None, &ed, &ml, now).unwrap();
    });
    let verify = time(iterations, || {
        verify_hybrid_export(&export, &record, &trust, now).unwrap();
    });
    let envelope_bytes = serde_json::to_vec(&record).unwrap().len();
    let result = serde_json::json!({
        "benchmark": "hybrid-audit-export-rust",
        "operations": { "sign_hybrid_export": summary(sign), "verify_hybrid_export": summary(verify) },
        "envelope_bytes_json": envelope_bytes,
        "environment": {
            "platform": std::env::consts::OS,
            "machine": std::env::consts::ARCH,
            "profile": if cfg!(debug_assertions) { "debug" } else { "release" },
        },
        "inputs": { "fixture": "contracts/fixtures/interop/rust-signed-export-v3.json", "seeds": "fixed (0..32, reversed)" },
        "note": "Indicative wall-clock medians on the machine recorded above. Not a service benchmark.",
    });
    std::fs::create_dir_all(&out_dir).unwrap();
    let name = format!("rust-{}-{}.json", std::env::consts::ARCH, std::env::consts::OS);
    std::fs::write(out_dir.join(name), serde_json::to_string_pretty(&result).unwrap() + "\n").unwrap();
    println!("{}", serde_json::to_string_pretty(&result["operations"]).unwrap());
}
