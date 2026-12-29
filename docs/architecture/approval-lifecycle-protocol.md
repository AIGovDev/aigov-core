# Approval lifecycle protocol (Core)

Status: IMPLEMENTATION IN PROGRESS — EXECUTABLE VALIDATION BLOCKED. The ingest checks in this change were written without
a build, and their unit tests have not been run. See "Validation status".

## Scope

This protocol governs human approval of consequential agent calls. It is not a new approval engine. It extends the
existing mechanisms and keeps `execution_authorization::approval_refusal` as the single gate for authority:

- `human_approved` is the neutral decision envelope. `decision` is `approve` or `deny`.
- `human_approval_revoked` records a revocation of an approval.
- `approval_evidence` (schema `aigov.human_approval.v2`) validates the signed binding of an approval.
- Consumption is the existing ledger-backed `approval_already_consumed` check, under the ledger lock.

No new endpoints are added. Decisions and revocations are submitted to the existing `POST /evidence`, by principals with the
approver role. Reads use the existing projections (`GET /compliance-summary`, `GET /bundle/{run_id}`).

## Identifiers and binding

- A **request** is identified by `(run_id, tool_call_id)`. `tool_call_id` is the identifier of the consequential call that
  needs approval.
- An **approval** is a `human_approved` event with `decision = approve`. Its `event_id` is the approval identifier.
- A **denial** is a `human_approved` event with `decision = deny` for the same request.
- A **revocation** is a `human_approval_revoked` event whose `approval_event_id` names an approval.
- Authorization binding (checked at consumption, existing): tenant, run, tool call, action, arguments digest, scope, approver,
  policy revision, validity window, signing key not revoked (`approval_refusal`, `approval_evidence::refusal`).

## State model

Per request, derived from the run's ledger (immutable events; no state is stored outside the ledger):

| State | Entered by | Left by |
|---|---|---|
| Requested | (no decision yet) | an approval (→ Approved) or a denial (→ Denied) |
| Approved(a) | `human_approved` decision=approve, the first decision for the request | revocation of a (→ Revoked), consumption of a (→ Consumed), expiry (→ Expired, derived) |
| Denied | `human_approved` decision=deny, the first decision for the request | none. **Terminal for the request.** |
| Revoked(a) | `human_approval_revoked` naming a | none. Terminal for a. |
| Consumed(a) | an authorized consequential call that names a | none. Terminal for a. |
| Expired(a) | time passes the approval's `expires_at_utc` | none (derived at use) |

Valid transitions: Requested → Approved; Requested → Denied; Approved → Revoked; Approved → Consumed; Approved → Expired.
Invalid transitions, refused at the boundary:

- Denied → anything (a denial creates no executable authority and cannot be approved later for the same request).
- A second decision for a request that already has one (`request_already_decided`).
- Revoked → Consumed, and Consumed → Revoked is recorded but **does not reverse the consumed use** (`approval_already_consumed`).
- A second revocation of the same approval (`revocation_already_recorded`).
- Revocation of a denial (`revocation_target_not_approval`) or of an unknown approval (`revocation_target_unknown`).

A new attempt for a denied request requires a **new `tool_call_id`** and a new request. That is the only way to re-request.

## Historical evidence and authority

Every decision, revocation and consumption is an immutable ledger record. Historical records remain independently verifiable
(hash chain, signatures). An approval, decision or revocation in the history never authorizes a new operation: authority is
evaluated by `approval_refusal` at the time of each consequential call, from the events of that run under the ledger lock.

## Linearization points

- **Decision acceptance** (approve or deny): the append of the `human_approved` record, under the ledger lock, after the
  `check_lifecycle_at_ingest` check of the run's events. Two concurrent decisions for one request are serialized by the lock;
  the second is refused with `request_already_decided`.
- **Revocation acceptance**: the append of `human_approval_revoked`, under the same lock and the same check.
- **Authorization and consumption**: the issuance of an execution authorization for a consequential call, under the same
  ledger lock, after `approval_refusal`. The consumption is then the record of that call; a second call using the same approval
  is refused with `approval_already_consumed`.
- Revocation and consumption therefore serialize on the same lock. A revocation that is appended before the consequential call
  is checked prevents that call's authorization. A consumption appended before the revocation remains a valid, recorded use.
- Projections are read without the lock and may be stale. They are never an authorization.

On the PostgreSQL ledger path the same checks run inside the transaction that appends the record, with the same ordering.

## Tenant isolation

Each event is appended to the ledger of the tenant resolved from the caller's API key. A run and its events are tenant-scoped.
Decisions and revocations from one tenant cannot name approvals of another: the lookup runs over that tenant's run events only.

## Duplicate submission, idempotency and unknown outcomes

- Retrying the same submission uses the same `event_id`. The existing duplicate path returns the original record outcome and
  appends nothing. A conflicting reuse of an `event_id` is refused.
- A client that times out or receives `LEDGER_WRITE_ABORTED` cannot know whether the record was written. It **must retry with the
  same `event_id`**. It must not submit a new decision or revocation under a new identifier to "fix" the outcome; that would be
  refused by `request_already_decided` or `revocation_already_recorded` if the first one was written, and would otherwise create
  a second decision.
- Consumption is never retried with a new identifier. The authorization identifier is fixed before the append.

## Crash recovery

The append is atomic: a record is either written with its hash, or not written. After a crash, retrying with the same
`event_id` returns the recorded result or applies the decision for the first time. No state is kept outside the ledger that
could disagree with it.

## Authentication and authorization

- `human_approved` and `human_approval_revoked` may be posted only by principals with the **approver** role
  (`role_may_post`). The approver identity must match the `approver` of the approval (existing principal checks).
- `consequential_tool_call` is posted by an **agent** principal. Core, not the caller, issues the authorization.
- Every submission carries the principal's bearer credential. A credential without a principal cannot post these types.

## Error semantics

Refusals return `policy_violation` with `reason=<code>` and no record is written. Codes added by this protocol:

- `decision_invalid`, `decision_request_missing`, `request_already_decided`
- `revocation_target_missing`, `revocation_target_unknown`, `revocation_target_not_approval`, `revocation_already_recorded`

Existing codes for consumption are unchanged (`approval_missing`, `approval_not_found`, `approval_revoked`,
`approval_not_approved`, `approval_tool_call_mismatch`, `approval_already_consumed`, `approval_expired`, and the v2 binding
codes).

## Not claimed

- Revocation does not reverse an external effect that has already occurred. Consumption records the authorization, not the
  execution. Execution evidence is separate.
- The check does not establish the freshness of a key or policy outside Core's ledger.
- Revocation is enforced at the Core consumption boundary only. A downstream system that acts without asking Core is outside
  this protocol.

## Validation status

- Implemented (unvalidated): `check_lifecycle_at_ingest` in `rust/src/approval_evidence.rs`, wired into the file-ledger and
  PostgreSQL-ledger lock-time checks in `rust/src/aigov_api.rs`; `human_approved` and `human_approval_revoked` always take the
  locked path.
- Syntax: both edited files pass `rustfmt --check` (parse and format). This is not compilation.
- Unit tests added in `approval_evidence.rs` (`lifecycle_ingest_tests`, 7 tests): **not run**.
- Not run: `cargo test`, PostgreSQL integration, the existing Core test suite. Existing tests that create two approvals for the
  same `tool_call_id` would now be refused; this has not been checked.
- Compliance Engine client changes to use `/evidence` are not in this change.
