# Rust ledger verification benchmark — 2026-11-30

## Result

This is a reproducible single-run measurement of AIGov Core's production Rust file-backed JSONL hash-chain verifier (`aigov_audit::verify_chain::verify_chain`). The benchmark was run by successful [GitHub Actions run 70](https://github.com/AIGovDev/aigov-core/actions/runs/46372457780) associated with [PR #537](https://github.com/AIGovDev/aigov-core/pull/537).

| Records | Scenario | Median (ms) | p95 (ms) | Ledger bytes |
| ---: | --- | ---: | ---: | ---: |
| 1,000 | valid | 1.450 | 1.494 | 522,943 |
| 1,000 | corrupt_first | 0.882 | 0.888 | 522,943 |
| 1,000 | corrupt_middle | 1.158 | 1.167 | 522,943 |
| 1,000 | corrupt_last | 1.435 | 1.438 | 522,943 |
| 10,000 | valid | 15.153 | 15.424 | 5,229,943 |
| 10,000 | corrupt_first | 8.725 | 9.102 | 5,229,943 |
| 10,000 | corrupt_middle | 11.270 | 11.671 | 5,229,943 |
| 10,000 | corrupt_last | 14.745 | 15.357 | 5,229,943 |
| 100,000 | valid | 165.307 | 174.726 | 52,299,943 |
| 100,000 | corrupt_first | 106.325 | 106.928 | 52,299,943 |
| 100,000 | corrupt_middle | 133.401 | 137.376 | 52,299,943 |
| 100,000 | corrupt_last | 160.121 | 160.598 | 52,299,943 |

Each scenario has five measured iterations after one unrecorded warm-up of that same file. The report's p95 uses nearest-rank selection. Each size uses deterministic synthetic records with 256-byte payloads; the run verified that intact ledgers pass and tampered ledgers fail.

## Provenance and environment

- Workflow run ID: `46372457780`, run number 70; conclusion: success.
- PR head: `4e2431702343aa8cbfe1eb397d78917fc9d1f6e0`.
- Benchmark JSON revision field: `16a77a0e49f880eb87741e4f2719a563cb5d214a` (the workflow's evaluated revision).
- Artifact ID: `15354309621`; ZIP SHA-256 from GitHub artifact metadata: `f911bd0b009a017a820abdebcfcdda4ca4c3caa8ebc57a1e24159001adc2fb55`.
- Environment captured by the benchmark: Linux, x86_64, release build, four available parallel workers, `rustc 1.100.1 (20ddd0171 2026-11-25)`.
- The workflow ran on `ubuntu-latest`; the benchmark did not capture an exact CPU model or machine SKU.
- Raw, machine-readable result: [ledger-verification-run-2026-11-30.json](ledger-verification-run-2026-11-30.json).

## Reproduce

From the repository root with stable Rust installed:

```bash
make long-ledger-verification-benchmark
```

The default command runs 1k, 10k, and 100k records; five timed iterations for each intact/first-corrupt/middle-corrupt/last-corrupt scenario; one unrecorded warm-up; and writes `benchmark-runs/ledger-verification.json`. The manual GitHub Actions workflow runs the same benchmark and uploads the JSON artifact.

## Limits

This result measures file-backed verification only. It excludes HTTP request latency, PostgreSQL, concurrent writers, fsync durability, signed-bundle verification, and cold-cache behavior. The dataset is synthetic, OS cache behavior is unmanaged, and five repetitions are insufficient to characterize tail behavior robustly. It is one hosted-runner snapshot, not a repeatability study. No equivalent cross-product workload was run, so no comparative claim is supported.
