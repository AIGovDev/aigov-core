# CI consolidation: measured baseline, modelled savings, and what is still to be measured

## Measured baseline (recent pull-request runs on staging, before this change)

Method: `gh run view --json jobs` on the last four completed pull_request runs of each workflow; minutes = completedAt − startedAt per
job, averaged per run. Runner minutes are per run, not per billing unit.

| Workflow | Jobs per run | Runner-min per run |
|---|---|---|
| Multi-host PostgreSQL authorization | 1 | 16.2 |
| agent-reference (6 component jobs) | 6 | 13.6 |
| Concurrent test isolation (stress) | 1 | 12.1 |
| Reproducibility (two independent clean runners) | 3 | 12.1 |
| aigov-ci | 1 | 6.3 |
| Formal invariants | 1 | 5.1 |
| compliance (7 jobs) | 7.2 | 2.5 |
| security-scan | 2.2 | 0.9 |
| supply-chain-audit | 3 | 3.6 |
| Other workflows (python-aigov, oss, CLA, branch policy, container, staging policy, etc.) | — | < 10 total |

Total of the measured workflows: about 107 runner-minutes per pull request, with about 61 jobs.

agent-reference per job (average, four runs): crash-consistency-gate 6.0, build-release-core 2.9, customer-pilot-end-to-end 1.6,
agent-reference-core-service 1.3, agent-reference-in-process 0.9, sdk-wheel-downstream 0.8.

## Modelled effect of the component scope (agent-reference only)

The model uses the measured per-job minutes above. It is a model, not a measurement, until the new workflow has run on the pull requests
listed in "To be measured".

| Change in a pull request | Components run | Runner-min (model) | Jobs (model) |
|---|---|---|---|
| Documentation only | none (scope + integration gate) | about 0.4 (scope and gate) | 2 (was 7 with build) |
| SDK only (examples, scripts, python) | build, core, customer, crash, sdk (python changes reach the Core tests) | about 13.6 + scope | 7 (no saving; the scope job adds a little) |
| Rust only | build, core, customer, crash (no sdk) | about 12.8 + scope | 6 |
| Workflow file only | all (the workflow itself is a Core-affecting path) | about 13.6 + scope | 7 |

The largest saving is for documentation-only and report-only pull requests. Pull requests that touch Core or Python still run crash
consistency (6.0 min), which is the largest single job; it is kept because it covers the authorization and fencing paths.

## Job-count reduction

- Required statuses: from 22 contexts on staging to 9 (see docs/ci/ci-consolidation-migration.md).
- Component jobs on documentation-only pull requests: from 6 to 0 (plus the scope and integration gate).

## To be measured (not claimed)

- The actual runner minutes and job counts of this pull request's own runs (code change: all components run; expected close to the
  baseline plus the scope job).
- A documentation-only pull request after the merge: the expected result is 2 jobs and about 0.4 runner-minutes for agent-reference.
- Scheduled and release validation: unchanged in this pull request (the full components still run on every event that is not a
  pull request, see the scope job).

## Reproducibility and security coverage

Unchanged: `reproducibility-ci.yml` (two independent runners), the keyless signing check, the CLA engine and its guard, the trusted audit,
the formal invariants, and every test suite. No check was removed; the agent-reference components are skipped only on pull requests
whose change set does not touch them, and that skip counts as a pass only when the change scope succeeded.
