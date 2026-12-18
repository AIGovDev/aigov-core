# Cryptographic benchmarks (hybrid audit-export envelope)

Reproducible timings for the Ed25519 + ML-DSA-65 envelope (`docs/security/hybrid-audit-export.md`). Both programs call the **implemented** functions of each language on the same committed fixture (`contracts/fixtures/interop/rust-signed-export-v3.json`) with the same fixed seeds, so the inputs are identical.

## What is measured

- `sign_hybrid_export`: canonical metadata, Ed25519 signature, ML-DSA-65 signature, and the verification the signer performs on its own output.
- `verify_hybrid_export`: export integrity validation, trust checks, digest recomputation, both signature checks.

Medians and 95th percentiles of wall-clock time, in microseconds, over 200 iterations. The envelope size is the JSON length of the signed record.

## Reproduce

Python, with the locked environment and the `pqc` extra:

    cd python && uv sync --frozen --extra pqc && cd ..
    python/.venv/bin/python benchmarks/crypto/python/bench_hybrid.py --out benchmarks/crypto/results

Rust, in release mode, with the locked dependencies shared with the core crate:

    cd benchmarks/crypto/rust
    CARGO_TARGET_DIR=/tmp/aigov-crypto-bench-target cargo run --release --locked -- ../results

`make crypto-bench` runs both. Results are written to `benchmarks/crypto/results/`, one file per language and machine.

## Limits

- Wall-clock time on one machine. These are indicative numbers, not service benchmarks, and not a performance claim for any deployment.
- The Python figures include Python-side canonicalization and export-integrity checks. They do not measure the ML-DSA-65 primitive alone.
- No CPU pinning, frequency control, or warm-up beyond one iteration. Repeat on the target hardware before using a number for capacity planning.
- The Rust benchmark must run in release mode. Debug timings are not meaningful.
- Dependencies are locked. `benchmarks/crypto/rust/Cargo.lock` equals `rust/Cargo.lock` except for the benchmark package's own entry.
