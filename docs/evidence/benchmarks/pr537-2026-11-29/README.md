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

## Exact-head validation run

The latest completed benchmark run associated with PR head `f3a7e4b21e103c6284e037ae5a0fcb072254ce1c` is also archived in `run-46275545333/`.

- Workflow run: [46275545333](https://github.com/AIGovDev/aigov-core/actions/runs/46275545333).
- Actions artifact: `core-http-postgres-benchmark-ddf7899a437a7a47a82c1202a639827d3fdf875b`, artifact ID `15316040928`, expires 2027-02-27.
- ZIP SHA-256: `4cc4b068c0ce1b39c87f450b8aa3ca60ca9b120c1d3253e34dbeca16c80a6d07`.
- PR head: `f3a7e4b21e103c6284e037ae5a0fcb072254ce1c`; measurements report GitHub's synthetic merge commit `ddf7899a437a7a47a82c1202a639827d3fdf875b`.
- HTTP, 100 events per run, four workers: 521.76–562.48 events/s; median latency 6.357–6.746 ms; p95 9.001–9.089 ms; p99 9.268–9.824 ms. All three runs retrieved every event and passed offline ledger verification.
- PostgreSQL ledger, 1,000 events per repetition: 818.26–861.07 events/s; p50 4.488–4.542 ms; p95 5.923–7.047 ms; p99 8.989–9.559 ms. All three checkpoints verified.

These are measured GitHub-hosted CI results for synthetic workloads, not production capacity or a multi-host throughput benchmark. The per-request/per-event raw samples are retained in the JSON and JSONL files. Verify their hashes with `cd run-46275545333 && sha256sum --check SHA256SUMS`.
