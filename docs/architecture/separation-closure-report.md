# Architectural separation: closure report

Status: **NOT CLOSED.** Rows 18 and 19 of the cross-repository matrix (`cross-repository-security-matrix.md`) are open. The
separation closes when every row passes on the validated commits.

Validated commits: Core `5b96bd64`; Compliance Engine `b45d123e`, validated against Core `5b96bd64` (engine regression log
`ce-regression-7-core5b96bd64.log`: 719 passed, 0 failed, exit 0).

## W1–W8

The repository's status table (`approval-authority-implementation-status.md`) lists the approval items but does not name them W1–W8.
The mapping below follows the order of that table. It is an inference and must be confirmed by the programme owner before this report is
relied on for W-numbered sign-off.

| W (inferred) | Item | State at `5b96bd64` | Evidence |
|---|---|---|---|
| W1 | Identity assertions (Core verifier, Python reference, shared vectors) | PASS | default suite; `py-vectors-5b96.log` (69 passed); engine `approval_identity_http` 21/21 |
| W2 | Dedicated authorization keys, per purpose, with a self-test and no shared seeds | PASS | Core default (`authorization_keys` unit tests); engine harness provisions per-purpose keys |
| W3 | Approval revocation: artifact, append-only table, ordering under the head lock, outbox reconciliation | PASS | Core `authorization_pg` (opt-in, all pass); two-volume rollback OK |
| W4 | Versioned endpoints (`/v1/*`) behind the tenant gate | PASS | engine lifecycle and identity suites run against the `/v1` routes |
| W5 | Production hybrid enforcement (promotion and consequential operations need a hybrid authorization and an approval) | PASS | engine `hybrid_promotion_e2e_pg` 1/1, `runtime_promotion_hybrid_pg` 1/1, `approval_lifecycle_http` 5/5 |
| W6 | Engine client on `/v1`, with the executor audience in the authorization request | PASS | engine `approval_lifecycle_http`; `executor_audience` in every direct authorization |
| W7 | Executor role: consequential operations are executor-only | PASS | Core principals unit tests; engine `core_principal_roles_http` |
| W8 | Legacy authorization retired; reserved fields refused; generic evidence cannot establish approval (Decision B) | PASS for Core and the engine's own paths; see the open rows | engine `legacy_retired_pg`; Core `approval_before_authorization`; engine `core_principal_roles_http`, `core_promotion_gate_http` |

## Architectural decisions

- **Decision A (SDK identity boundary).** The key boundary holds: the gateway seed is read only by the engine's gateway route, and the
  Python identity module only verifies. `docs/operations/sdk-identity-boundary.md` documents the provisioning and trust model. The
  **functional** migration is not done: the trusted SDK, the smolagents adapter, the CLI and the integration examples still submit the
  retired form. Core refuses it explicitly, so they fail closed. Row 19 is open.
- **Decision B (generic evidence).** Implemented and validated (rows 4, 5). The approval lifecycle is the only writer of a human approval.

## Open items

1. Row 19: migrate the trusted SDK, the smolagents adapter, the CLI, the integration examples and their documentation to the gateway
   boundary. The trusted executor verifies a different authorization format from the hybrid authorization Core issues, so this is a
   redesign of the executor's verification path as well as a change of call sites.
2. Row 18: the signed policy's approver allowlist must be driven through the lifecycle route (`POST /v1/approvals`) by a test, so that
   the allowlist's coverage is restored on the route that now records approvals.
3. The opt-in suites and the cross-repository matrix are run on `5b96bd64`. Any later code change requires them to be run again.

## Pin

The Compliance Engine's `CORE_REF` remains `4fa1f328`. It is not moved, because the separation is not closed and row 19 is open.

## Phase 4

Phase 4 is deferred until the separation is complete (the programme's standing decision). No Phase 4 task has been started.
