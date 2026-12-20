//! Reproducible timing of the Cryptographic Trust Layer (Rust). Fixed seeds and payload; the same fixture as
//! `benchmarks/crypto/python/bench_crypto_trust.py`.
//!
//! Run: `cargo run --release --locked --example crypto_trust_bench -- <output-dir>`
//! Iterations: `CRYPTO_TRUST_BENCH_ITERATIONS` (default 200).

use aigov_audit::crypto_trust::{
    load_trust, public_keys_for_seeds, sign_envelope, verify_envelope, SignRequest,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use std::time::Instant;

const ED_SEED: [u8; 32] = [0x11; 32];
const ML_SEED: [u8; 32] = [0x22; 32];

fn stats(mut samples: Vec<f64>) -> Value {
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = samples.len();
    let median = samples[n / 2];
    let p95 = samples[((n as f64) * 0.95).ceil() as usize - 1];
    json!({"n": n, "median_us": (median * 10.0).round() / 10.0, "p95_us": (p95 * 10.0).round() / 10.0})
}

fn main() {
    let out_dir = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "benchmarks/crypto/results".to_string());
    let iterations: usize = std::env::var("CRYPTO_TRUST_BENCH_ITERATIONS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(200);
    let (ed_pub, ml_pub) = public_keys_for_seeds(&ED_SEED, &ML_SEED).unwrap();
    let trust_doc = json!({
        "schema": "aigov.crypto_trust.v2",
        "issuers": [{"issuer_id": "bench", "keys": [{
            "profile": "hybrid-v1",
            "ed25519_public_key_base64": STANDARD.encode(ed_pub),
            "ml_dsa_65_public_key_base64": STANDARD.encode(ml_pub),
            "purposes": ["policy_bundle"],
            "active_from_utc": "2020-01-01T00:00:00Z",
            "active_until_utc": null,
            "revoked_at_utc": null
        }]}]
    });
    let trust = load_trust(&trust_doc).unwrap();
    let now: DateTime<Utc> = "2030-01-01T00:00:00Z".parse().unwrap();
    let payload = json!({"policy": "bench", "rules": [1, 2, 3], "note": "fixed fixture"});
    let bundle = "f".repeat(64);
    let req = SignRequest {
        purpose: "policy_bundle",
        issuer_id: "bench",
        signer: "bench",
        created_at_utc: "2029-12-31T00:00:00Z",
        expires_at_utc: None,
        payload: &payload,
        ed25519_seed: &ED_SEED,
        ml_dsa_65_seed: &ML_SEED,
        trust: &trust,
        now,
        profile: "hybrid-v1",
        policy_bundle_digest: Some(&bundle),
    };
    let envelope = sign_envelope(&req).expect("sign");
    let mut sign_us = Vec::with_capacity(iterations);
    let mut verify_us = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let t = Instant::now();
        std::hint::black_box(sign_envelope(&req).expect("sign"));
        sign_us.push(t.elapsed().as_secs_f64() * 1e6);
        let t = Instant::now();
        let reason = verify_envelope(
            &envelope,
            &payload,
            &trust,
            now,
            &["hybrid-v1"],
            Some(&bundle),
        );
        std::hint::black_box(reason);
        verify_us.push(t.elapsed().as_secs_f64() * 1e6);
        assert_eq!(reason, aigov_audit::crypto_trust::Reason::Ok);
    }
    let result = json!({
        "schema": "aigov.crypto_trust_bench.v1",
        "language": "rust",
        "profile": "hybrid-v1",
        "iterations": iterations,
        "envelope_bytes_json": serde_json::to_string(&envelope).unwrap().len(),
        "operations": {"sign_envelope": stats(sign_us), "verify_envelope": stats(verify_us)},
        "environment": {"os": std::env::consts::OS, "arch": std::env::consts::ARCH, "build": "release"},
    });
    let name = format!(
        "{}/crypto-trust-rust-{}-{}.json",
        out_dir,
        std::env::consts::ARCH,
        std::env::consts::OS
    );
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::write(&name, serde_json::to_string_pretty(&result).unwrap() + "\n").unwrap();
    println!("wrote {name}");
}
