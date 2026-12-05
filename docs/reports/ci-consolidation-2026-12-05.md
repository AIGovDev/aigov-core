# CI consolidation and component-sensitive validation (2026-12-05)

Scope of this change (PR #568): the required checks are consolidated into nine fail-closed gates; the aggregate of each group is
protected by its own run block; expensive integration validation runs only for the components it covers, with fail-closed change
detection; full validation runs on schedule and at release gates. No ruleset is changed here.

## Root cause of the five failed compliance checks on 4d3332a

`report_gate` failed because the pull request changes core paths and contains no `docs/reports/*.md` change. The compliance contract
requires exactly one report per pull request. `report_content`, `make_verify`, `evidence_pack` and `upload_evidence_packs` failed
only because their prelude depends on `report_gate`. The contract was not changed. This report is that one change.

## Evaluation gate

Passes when, on the exact head of this pull request, every covered job of the nine required gates is `success`, and the component
detection is proven fail-closed by the negative controls in `tests/test_aggregate_gate.py` and `tests/test_change_scope.py`.
Measured runner-minute and job-count changes are recorded in `docs/ci/ci-consolidation-metrics.md`.

## Human approval gate

Not approved for merge. The ruleset migration and the administrative protection of the aggregate definitions are owner actions
(`docs/ci/ci-consolidation-migration.md`). Merging into `staging` needs the owner's approval.
