# Change review record: PR #681 approval-evidence v2

Date: 2026-12-23  
Pull request: https://github.com/AIGovDev/aigov-core/pull/681

## Scope

This PR adds a signed, versioned binding to the existing `human_approved` evidence event and checks it at ingestion and immediately before consequential tool-call authorization. It also exposes in-force policy revisions so approvals can bind to the policy Core will enforce. The PR does not add a separate approval engine or endpoint.

## Review

The v2 path binds approval identity, tenant, run, tool, argument digest, subject, policy revision, validity window, nonce, approver authority, trusted signing key, and signature. The ledger-backed consumption check remains responsible for single use.

The PR description defines the compatibility behavior: legacy approvals retain their historical behavior by default, while operators can set `AIGOV_APPROVAL_REQUIRE_V2=1` to refuse them. The implementation now follows that contract. V2 approval records still fail closed when trust is missing or malformed.

## Evaluation gate

The PR records passing targeted approval-v2 tests. Before the latest changes, CI also reported Rust formatting issues and failures in several integration suites, including cases where legacy approvals were refused. Rust formatting has been applied and the legacy-v2 environment gate aligned with the PR contract. GitHub Actions has restarted the required checks for the updated head; results are pending, so no passing result is claimed yet.

## Human approval gate

This report is not human security approval. No reviewer approval is recorded here. Merge remains subject to successful required CI and the repository's normal review and branch-protection requirements.

## Conclusion

The default compatibility behavior now matches the PR's documented contract. The v2 binding remains opt-in as a mandatory policy through `AIGOV_APPROVAL_REQUIRE_V2=1`. Required CI is still running; this report is not approval to merge.
