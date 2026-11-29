# PR #537 benchmark evidence archive

This directory preserves the raw output from the GitHub Actions run so it remains available in Git history after the Actions artifact expires.

- PR head at the time of the run: `7ce533a5e1b2a7354928a4f6d56005485008015d`.
- Workflow run: [46269839501](https://github.com/AIGovDev/aigov-core/actions/runs/46269839501).
- Actions artifact: `core-http-postgres-benchmark-d2778747a92330f4837f5951e1880cc256121915`, artifact ID `15314080670`.
- SHA-256 of the downloaded artifact ZIP: `d7fef44fb90c6ac6d4238ee31398d623f59f3ee3d25513b038332ba7d0564d64`.
- The benchmark reports revision `d2778747a92330f4837f5951e1880cc256121915`, GitHub's synthetic PR merge commit. This is distinct from the PR head above.
- Environment and workload: Linux x86_64 GitHub-hosted runner, rustc 1.100.1, Python 3.12.16, PostgreSQL 18 Alpine service, three HTTP runs of 100 events each with four workers. The PostgreSQL ledger harness ran three repetitions of 1,000 events.

The JSON files retain the per-request latency samples, and the JSONL file retains the PostgreSQL harness output. The CI host and disposable database are synthetic; these measurements are not production capacity claims and do not measure network partitions or failover. The HTTP run's offline verifier accepted the resulting 300-record ledger and each report confirms all event IDs were retrieved.

The source artifact's `core.log` and test log are intentionally excluded; this archive retains benchmark evidence only. SHA-256 digests for every raw data file are recorded in `SHA256SUMS`; verify them with `sha256sum --check SHA256SUMS`.
