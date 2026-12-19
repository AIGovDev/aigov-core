# Reproducible cryptographic benchmarks for the hybrid envelope (2026-12-19)

## Scope

Phase 0, PR 0.2 of `docs/security/POST_QUANTUM_MIGRATION_ROADMAP.md`. Adds two reproducible benchmark programs, one per language, and their recorded results. Behaviour is unchanged: the programs call the existing `hybrid_export` implementations and do not modify them.

- `benchmarks/crypto/rust/`: a standalone crate that depends on the core crate by path. Its lockfile equals `rust/Cargo.lock` plus the benchmark package's own entry.
- `benchmarks/crypto/python/bench_hybrid.py`: uses the locked Python environment.
- `benchmarks/crypto/results/`: one JSON file per language and machine, with the environment recorded.
- `make crypto-bench` runs both. It is not a CI gate.

## Results (indicative, one machine)

Machine: Apple silicon (arm64), macOS. Median and 95th percentile over 200 iterations, microseconds.

| Language | Operation | Median | p95 |
|---|---|---|---|
| Rust (release) | sign | 184.9 | 300.5 |
| Rust (release) | verify | 65.0 | 77.9 |
| Python 3.11 | sign | 1382.4 | 1822.9 |
| Python 3.11 | verify | 569.4 | 661.2 |

The envelope is 4965 bytes as JSON in the Rust run and 4984 bytes in the Python run (the benchmark measures the serialized record with each language's default JSON writer; the difference is most likely separator whitespace in the Python default, which the benchmark does not normalize). The Python figures include Python-side canonicalization and export-integrity validation, so they are not a measure of the ML-DSA-65 primitive alone.

## Evaluation gate

Status: pass for the local checks listed below. The GitHub checks on the PR head are the authority for merge.

- `cargo run --release --locked` in `benchmarks/crypto/rust` with `CARGO_TARGET_DIR` set outside the tree: built and ran, wrote `rust-aarch64-macos.json`.
- `benchmarks/crypto/python/bench_hybrid.py` with the locked environment (`uv sync --frozen --extra pqc`): ran, wrote `python-arm64-darwin.json`.
- `make gate`: pass.
- `scripts/validate_docs_links.py`: pass.
- Results scanned for local paths and user names: none.

Not run here: the benchmark is not a test and is not in CI. Repeat on the target hardware before using any number for capacity planning.

## Human approval gate

Status: pending maintainer review.

Reviewer: pending.
