# Change review record: PR #681 approval-evidence v2

Date: 2026-12-23  
Pull request: https://github.com/AIGovDev/aigov-core/pull/681

## Scope

This PR adds a signed, versioned binding to the existing `human_approved` evidence event and checks it at ingestion and immediately before consequential tool-call authorization. It also exposes in-force policy revisions so approvals can bind to the policy Core will enforce. The PR does not add a separate approval engine or endpoint.

## Review

The v2 path binds approval identity, tenant, run, tool, argument digest, subject, policy revision, validity window, nonce, approver authority, trusted signing key, and signature. The ledger-backed consumption check remains responsible for single use.

A behavior decision is unresolved: the PR description says legacy approvals retain their existing behavior and can be refused by setting `AIGOV_APPROVAL_REQUIRE_V2=1`; the implementation instead requires v2 by default and uses the inverse `AIGOV_APPROVAL_ALLOW_LEGACY` variable. These choices produce different authorization behavior and must be reconciled before merge.

## Evaluation gate

The PR records passing targeted approval-v2 tests. The checked commit also has failing required workflows: Rust formatting; the compliance report gate because this review record was missing; PostgreSQL authorization and concurrent-isolation tests; and agent-reference integration tests. Several failures report legacy approvals refused, while some service tests time out or return HTTP 400. These are not treated as passing evidence. Re-run the affected checks after the default-compatibility decision and code changes.

## Human approval gate

This report is not human security approval. No reviewer approval is recorded here. The default treatment of legacy approvals needs an explicit resolution, and the remaining failed required checks must pass before merge.

## Conclusion

The v2 binding is a consequential security change. The implementation and PR description currently disagree about the default for legacy approvals, and required CI is not green. Do not treat this report as approval to merge.
