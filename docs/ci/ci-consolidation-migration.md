# CI consolidation: final required statuses and ruleset migration (2026-12-05)

Status: the workflows are changed in this PR (from `staging`); **no ruleset has been changed.** Rulesets, CLA App configuration and
merges are owner actions.

## Exact final required statuses (9)

| # | Required status | Produced by | Covers |
|---|---|---|---|
| 1 | `aigov-core-portable` | `aigov-ci.yml` | Rust portable build (unchanged) |
| 2 | `CLA / agreement` | `cla-enforcement.yml` (commit status) | CLA enforcement engine (renamed from `CLA v2 / agreement`, see `docs/ci/cla-consolidation.md`) |
| 3 | `python-smoke` | `python-aigov.yml` | Python smoke (unchanged) |
| 4 | `oss-developer-experience-checks` | `oss-developer-experience.yml` | OSS checks (unchanged) |
| 5 | `enforce-branch-policy` | `enforce-branch-policy.yml` | Branch policy (unchanged) |
| 6 | `compliance-gate` | `compliance.yml` (new aggregate) | `changes`, `reports_present`, `report_gate`, `report_content`, `make_verify`, `evidence_pack`, `upload_evidence_packs` |
| 7 | `integration-gate` | `agent-reference.yml` (new aggregate) | `in-process`, `core-service`, `customer-pilot`, `crash-consistency`, `sdk-wheel` |
| 8 | `supply-chain-gate-a` | `supply-chain-audit.yml` (new aggregate) | `dependabot-config`, `cargo-audit`, `pip-audit` |
| 9 | `supply-chain-gate-b` | `security-scan.yml` (new aggregate) | `secret-scan`, `dependency-scan` |

Current staging ruleset (22 contexts) becomes these 9. The 17 removed contexts are the jobs now covered by the aggregates
(`cargo-audit`, `agent-reference-in-process`, `agent-reference-core-service`, `customer-pilot-end-to-end`, `crash-consistency-gate`,
`sdk-wheel-downstream`, `secret-scan`, `dependency-scan`, `dependabot-config`, `pip-audit`, `changes`, `reports_present`, `report_gate`,
`report_content`, `make_verify`, `evidence_pack`, `upload_evidence_packs`).

## Fail-closed behaviour

Each aggregate has `if: always()` and passes only when every covered job's result is exactly `success`. A failed, cancelled, skipped,
timed-out, missing or unknown result fails it. The decision is the `run:` block of each aggregate job; the tests run that block with
crafted needs contexts (`tests/test_aggregate_gate.py`, 10 negative controls, including a mutant that lets skipped jobs pass, which
the tests reject). Each aggregate's `needs` is checked against its expected list, so the configuration cannot drift silently.

The compliance workflow no longer has a path filter, so its required checks are emitted on every pull request into `main` or
`staging`.

## Ruleset migration procedure (owner)

Keep every existing required status functional during the migration; nothing is removed until the aggregates have passed.

1. **Phase 0 (this PR merged to staging):** the old jobs still run and still emit their statuses; the aggregates emit the four new
   names. Ruleset change: add `compliance-gate`, `integration-gate`, `supply-chain-gate-a`, `supply-chain-gate-b` as required, keeping
   all 22 existing contexts.
2. **Phase 0 check:** on a test pull request into `staging`, all 26 contexts must be `success`; no context may stay `Expected`.
   Negative control: on a throwaway branch, make one covered job fail and confirm the aggregate turns red.
3. **Phase 1:** remove the 17 covered contexts from the staging ruleset. Required afterwards: exactly the 9 contexts above.
4. **Phase 2:** remove the retired `CLA Assistant` check and its GitHub App installation (external, owner). Verify that
   `CLA v2 / agreement` was the only CLA gate on a new pull request before the rename (verified on PR #567 and PR #563: success on the exact head,
   created automatically).
5. **Retained:** `cla-audit.yml` (formerly `cla-v2-trusted-shadow.yml`) (read-only audit, not a required status) stays until live acceptance and rejection of an
   unsigned contributor are verified with a real test account (owner action; not verified here).

## Not changed by this PR

- Reproducibility builds (`reproducibility-ci.yml`, two independent runners) stay separate, unchanged.
- Rust, Python, OSS and branch-policy checks keep their names and jobs.
- Expensive specialised validation (multi-host PostgreSQL, container runtime, stress) is not moved to scheduled or release-only runs in
  this PR. Moving them changes which changes are validated before merge, so it needs an owner decision; it is recorded as open.

## Residual risk (owner decision)

A pull request can change the aggregate's own workflow file, because a pull request runs its head's workflows (finding S-02 in
`docs/ci/consolidated-findings.md`). The complete fix is a ruleset that requires workflows from the protected base branch, or a
CODEOWNERS rule on `.github/workflows/**`; both are administrative changes and are not made here.
