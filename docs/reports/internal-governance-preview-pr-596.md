# Audit report: internal governance preview (PR #596)

## Scope
Reviewed PR head `ea51a172e4b971f1b04e38489b5fb3a6bd5d3c63`. The change introduces an internal read-only POST /governance-preview endpoint, a governance preview module, OpenAPI documentation and route inventory coverage. It is not production enforcement.

## Security and compliance considerations
The handler obtains the resolved ledger tenant from middleware, reads tenant-scoped events, derives a base verdict from ledger state, and supplies no trusted overlay. Allowlisted enforced-mode preview fails closed when the overlay is missing. The response explicitly sets authorizes_execution to false. The stable compliance summary is intended to remain unchanged. Unit tests in the diff cover missing overlay, exact allowlist matching, rollback modes and non-promotion of invalid, blocked or unknown verdicts. These are source-review observations, not an independent end-to-end security attestation.

## Evaluation gate
The preview derives its base verdict and reason codes from the authenticated tenant's ledger. It does not accept a caller-supplied verdict or trusted overlay. Without a trusted overlay, allowlisted enforced-mode preview returns BLOCKED; off and shadow remain non-enforcing views. The source-level tests cover missing overlay and non-promotion of INVALID, BLOCKED, and unknown base values. This is a read-only evaluation path; fresh CI is still required on the updated PR head.

## Human approval gate
This endpoint neither collects nor consumes human approvals and always returns `authorizes_execution: false`, even when the preview verdict is VALID. It is not a substitute for the existing approval or execution path. No approval or deployment was performed. The change is not approved for production enforcement.

## Verification evidence
GitHub Actions for the reviewed head reported 15 successful workflows, including security, aigov-ci, python-aigov, formal invariants, reproducibility, container-runtime and multi-host PostgreSQL authorization. Compliance run 50015614985 failed at report_gate because no audit report was changed; downstream compliance jobs failed their upstream preconditions. See https://github.com/AIGovDev/aigov-core/actions/runs/50015614985 . This report addresses the missing-report prerequisite without weakening the gate. Fresh CI and portable evidence verification are required on the resulting head; no local test execution or fresh CI success is claimed here.

## Residual risks and disposition
HTTP-level authentication and tenant isolation, response contract consistency and integration with the latest staging must be verified before merge. Trusted overlay producers, runtime decision audit enrichment and production execution enforcement remain out of scope. Production enablement: NO-GO. Merge readiness: pending fresh required checks and conflict resolution if applicable.
