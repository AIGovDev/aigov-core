# PR #738 release validation fixture audit

## Scope

This change updates Python test fixtures and retry expectations and restores the release candidate version in CITATION.cff. Production authorization, policy evaluation, and ledger code are unchanged.

## Security properties

- The legacy E2E fixtures explicitly opt into a signed test policy for data_registered and model_trained. The default governance fixture still rejects unknown event types.
- The model_trained rule requires a prior data_registered event for the same run.
- Identical retries must return the original record hash without execution authorization. Conflicting requests must return 409.
- The shared-ledger test checks that ten pairs of concurrent identical requests produce ten records with no duplicate IDs or chain violations.

## Validation

The original scheduled run [52491533204](https://github.com/AIGovDev/aigov-core/actions/runs/52491533204) failed in Python tests. The documented idempotency contract permits HTTP 200 for identical retries. The old tests expected a conflict.

[Manual release validation 52504645309](https://github.com/AIGovDev/aigov-core/actions/runs/52504645309) passed on commit 762d36c88b85e5868d2f78762202320d10cac3a3, with 2179 Python tests passed and 149 skipped. Rust tests, enterprise readiness, and release artifact builds also passed.

The subsequent report-only commit supplies the required compliance report. Fresh compliance checks and human review remain necessary before merging.

## Evaluation gate

- [x] Full release validation passed for the implementation commit, as linked above.
- [ ] Compliance and remaining required checks must pass on the final PR head.

## Human approval gate

- [ ] Review the signed test-policy scope and confirm production policy is unchanged.
- [ ] Review retry, conflict, and ledger-count assertions before merging.
