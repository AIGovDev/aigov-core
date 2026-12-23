# PR #697 verification endpoints and approval binding audit

## Scope

This change adds tenant-scoped `/verify-log` and `/verify-immutable` endpoints and strengthens `/verify` around the recorded checkpoint state. The handlers reuse Core's existing chain, immutable-store, tenant-authentication, and policy checks. They do not add an alternate authorization path.

Approval-evidence changes bind a v2 human approval to the action, arguments, run, tenant, approver, validity window, and policy revision. The production default rejects historical unsigned approvals. Compatibility is enabled only in tests that explicitly replay historical records; no production default is relaxed.

## Security properties and limits

- Verification uses the authenticated tenant's own ledger and refuses invalid chain state.
- The immutable endpoint fails closed when no immutable backend is configured.
- Unknown or incomplete digest-version inputs are rejected rather than inferred.
- These endpoints report the configured service's evidence. They do not prove that an external service acted on the evidence or that a third-party copy is complete.
- Legacy approval compatibility remains an explicit operator setting and must not be enabled for production deployments.

## Validation

Targeted local validation recorded for this change: Rust formatting and compilation, plus the HTTP verification-endpoint integration test. The first remote run exposed two integration gaps: older test fixtures used legacy approvals after the production default became v2-only, and the repository compliance workflow requires a report for Core changes. Test-only compatibility is now scoped to the historical fixtures and disposable CI Core; production behavior remains strict. Fresh remote CI on the revised head is required before merge.

## Evaluation gate

- [x] Verification endpoints are authenticated and tenant-scoped.
- [x] Invalid chain state and absent immutable storage fail closed.
- [x] Legacy approval opt-in is limited to historical test fixtures.
- [ ] Fresh required CI is green on the final PR head.
- [ ] Review endpoint semantics and failure codes against the Compliance Engine client.

## Human approval gate

- [ ] Security review confirms the v2-only production default and legacy compatibility boundary.
- [ ] Maintainer review confirms the HTTP response codes and error payloads.
- [ ] Merge only after all required checks pass.
