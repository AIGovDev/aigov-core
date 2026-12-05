# CI consolidation and component-sensitive validation (2026-12-05)

Scope of this change (PR #568): the required checks are consolidated into eight fail-closed gates; the aggregate of each group is
protected by its own run block; expensive integration validation runs only for the components it covers, with fail-closed change
detection; full validation runs on schedule and at release gates. No ruleset is changed here.

## Second consolidation pass (workflow files and jobs)

Counted from the workflow files: 31 workflow files and 68 jobs before this pass, 27 files and 62 jobs after.

Deleted, with the coverage that remains:
- `cla-security.yml`: the CLA security guard runs as a step of the required job `aigov-core-portable`. Same script, same checks.
- `nightly-full-validation.yml`: its full Rust suite, full Python suite and enterprise readiness check are in `release-validation.yml`, which now also runs on the nightly schedule. Its self-hosted ARM64 runner `aigov-nightly` is not registered, and its scheduled runs were all cancelled, so the nightly run never completed.
- `reproducible-build.yml`: fully covered by the two-clean-builder job of `independent-reproducible-build.yml` (the same binary comparison, with `SHA256SUMS`).
- `security-scan.yml` and `supply-chain-audit.yml`: merged into `security.yml`. Every job keeps its identifier (`secret-scan`, `dependency-scan`, `dependabot-config`, `cargo-audit`, `pip-audit`). The two gates are one `security-gate` (fail-closed, all five required).

Kept on purpose: `independent-reproducible-build.yml` and `reproducibility-ci.yml` (different toolchains: host versus digest-pinned image; independent reproducibility is required), `aigov-smoke.yml` (operator smoke with no coverage elsewhere; its test requires it to remain manual), `huggingface-live.yml` and `sync-huggingface-space.yml` (the write-capable sync must stay apart from the scheduled read-only demo), `ledger-verification-benchmark.yml` and `core-http-benchmark.yml` (different inputs, paths and artefacts), `keyless-signing-ci.yml` (the only pull-request check of the signing path).

Required statuses: 9 planned, now 8 (`security-gate` replaces `supply-chain-gate-a` and `supply-chain-gate-b`).

## Root cause of the five failed compliance checks on 4d3332a

`report_gate` failed because the pull request changes core paths and contains no `docs/reports/*.md` change. The compliance contract
requires exactly one report per pull request. `report_content`, `make_verify`, `evidence_pack` and `upload_evidence_packs` failed
only because their prelude depends on `report_gate`. The contract was not changed. This report is that one change.

## Evaluation gate

Passes when, on the exact head of this pull request, every covered job of the eight required gates is `success`, and the component
detection is proven fail-closed by the negative controls in `tests/test_aggregate_gate.py` and `tests/test_change_scope.py`.
Measured runner-minute and job-count changes are recorded in `docs/ci/ci-consolidation-metrics.md`.

## Human approval gate

Not approved for merge. The ruleset migration and the administrative protection of the aggregate definitions are owner actions
(`docs/ci/ci-consolidation-migration.md`). Merging into `staging` needs the owner's approval.
