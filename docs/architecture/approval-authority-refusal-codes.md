# Approval authority: refusal codes (W4 deliverable)

Status: complete for the W4 refusal-code reconciliation on the recorded scope. The [original contract](approval-authority-http-contract.md) (sections 3.1–3.6, originally drafted at `d7a54b1c`) is now preserved exactly from PR #740. See [contract reconciliation](approval-authority-http-contract-reconciliation.md) for other original-contract equivalence questions. Each contract code is listed with what Core emits, where it is pinned, and its status.

Status labels: **Emitted** (the contract name is emitted and pinned by a test); **Amended** (the contract name is replaced by the name
Core emits, for the reason given; the contract text is amended to match, and the owner reviews the amendment); **Implemented in W4** (the
code is new in this stage).

Pinned means a test asserts the code against a real Core (PostgreSQL, or the in-process router where the refusal precedes the database).
"Engine" is the Compliance Engine's Core-backed suites (`rust/tests/*` in the engine repository, run against the Core build in the
closure report).

## Endpoint 3.1 POST /approvals (`/v1/approvals`)

| Contract code | Emitted | Status | Pinned by |
|---|---|---|---|
| IDENTITY_INVALID | `IDENTITY_INVALID` (401): identity assertion refused | Emitted | engine `w4_refusal_codes_pg` |
| APPROVER_NOT_REGISTERED | `HUMAN_NOT_REGISTERED` (403): the verified human is not registered in the tenant | Amended, approved by the owner: `HUMAN_NOT_REGISTERED`. Semantically equivalent (the verified human is not registered in the tenant); the same refusal, the same status | engine `w4_refusal_codes_pg` |
| APPROVAL_INVALID | `APPROVAL_INVALID` (422): the approval does not verify | Emitted | engine `w4_refusal_codes_pg` |
| APPROVAL_EXPIRED | `APPROVAL_EXPIRED` | Emitted | engine `approval_lifecycle_http` |
| APPROVAL_ID_CONFLICT | `APPROVAL_ID_CONFLICT` (409): a different approval under the same id | Emitted | engine `approval_identity_http` |
| DOWNGRADE_REFUSED | `DOWNGRADE_REFUSED` (422): a single-algorithm envelope, or a profile other than `hybrid-v1` | **Implemented in W4**. Unit-tested by `approval_api::refusal_code_tests`; the verifier's reasons `profile_not_allowed`, `unknown_profile` and `signature_missing` map to it | Core unit tests |
| CORE_TRUST_UNAVAILABLE | `APPROVAL_AUTHORITY_UNAVAILABLE` (503): no approval authority is configured. A trust that is configured but invalid refuses startup (fail closed), so the runtime refusal is the authority's absence. Same meaning; no security distinction lost | Amended, approved by the owner | Core `approval_authority_unavailable_http` |
| (PRINCIPAL_MISMATCH) | `PRINCIPAL_MISMATCH` (403): the approval does not name the verified human's principal | Not in the contract; kept. It is the binding of section 3.1 step 3 | engine `w4_refusal_codes_pg` |

## Endpoint 3.2 POST /authorizations (`/v1/authorizations`)

| Contract code | Emitted | Status | Pinned by |
|---|---|---|---|
| APPROVAL_NOT_RECORDED | `APPROVAL_NOT_RECORDED` | Emitted | engine `w4_refusal_codes_pg` |
| APPROVAL_REVOKED | `APPROVAL_REVOKED` | Emitted | engine `approval_identity_http`, `approval_lifecycle_http` |
| APPROVAL_EXPIRED | `APPROVAL_EXPIRED` | Emitted | engine `approval_lifecycle_http` |
| APPROVAL_ALREADY_CONSUMED | `APPROVAL_ALREADY_CONSUMED` (the authorization is not issued when the approval is consumed) | Emitted | engine `w4_refusal_codes_pg` |
| BINDING_MISMATCH | `BINDING_MISMATCH` | Emitted | engine `w4_refusal_codes_pg` |
| SIGNING_UNAVAILABLE | `SIGNING_UNAVAILABLE` (503, nothing recorded; the retry succeeds) | Emitted | engine `signing_unavailable_http` (fault-injection Core) |

## Endpoint 3.3 commit through POST /evidence

| Contract code | Emitted | Status | Pinned by |
|---|---|---|---|
| APPROVAL_CONSUMED (409) | `APPROVAL_CONSUMED` at commit: a second use of a consumed approval writes nothing | Emitted | engine `w8_scenarios_pg`, `hybrid_promotion_e2e_pg`, `approval_lifecycle_http` |
| DUPLICATE_EVENT_ID (409) | `DUPLICATE_EVENT_ID` | Emitted | engine `hybrid_promotion_e2e_pg`, `approval_lifecycle_http` |
| (requests without a hybrid authorization) | `HYBRID_AUTHORIZATION_REQUIRED` and `LEGACY_AUTHORIZATION_RETIRED` | Emitted (DOWNGRADE of the commit path) | engine `runtime_promotion_hybrid_pg`, `legacy_retired_pg` |
| Generic `human_approved` (Decision B) | `APPROVAL_LIFECYCLE_REQUIRED` (403) in every tenant, nothing recorded | Emitted | Core `human_approval_tenant_http` |

## Endpoint 3.4 POST /approval-revocations

| Contract code | Emitted | Status | Pinned by |
|---|---|---|---|
| IDENTITY_INVALID | `IDENTITY_INVALID` | Emitted | engine `w4_refusal_codes_pg` |
| APPROVER_NOT_RECORDED | Split, as the owner approved (`APPROVAL_NOT_FOUND`), with one distinction kept on purpose. `APPROVAL_NOT_FOUND`: no such approval in the tenant. `PRINCIPAL_MISMATCH`: the revoker is not the principal that recorded the approval. A single `APPROVAL_NOT_FOUND` for both would merge an unauthorized revoker with a missing approval, which is a security distinction, so that case keeps `PRINCIPAL_MISMATCH` | Amended, approved by the owner, narrowed after verification | engine `w4_refusal_codes_pg` |
| APPROVAL_CONSUMED (409) | `APPROVAL_CONSUMED`: a consumed approval is not revocable | Emitted | engine `approval_identity_http` |
| APPROVAL_NOT_FOUND | `APPROVAL_NOT_FOUND` | Emitted | engine `w4_refusal_codes_pg` |

## Endpoint 3.5 GET /approvals/{approval_id} (`/v1/approvals/{id}`)

| Contract code | Emitted | Status | Pinned by |
|---|---|---|---|
| APPROVAL_NOT_FOUND (404) | `APPROVAL_NOT_FOUND`, also for cross-tenant ids | Emitted | engine `w4_refusal_codes_pg` |
| (no authority) | `APPROVAL_AUTHORITY_UNAVAILABLE` (503) | Emitted | Core `approval_authority_unavailable_http` |

## Endpoint 3.6 GET /evidence-records/{run_id}

| Contract code | Emitted | Status | Pinned by |
|---|---|---|---|
| run_not_found (404) | `run_not_found` | Emitted | Core `tenant_isolation_http`; engine `evidence_verification_http` |

## Summary

- Every stable contract code is emitted under its contract name or an amended name listed above. No contract code is left without an
  emitting path.
- New in this stage: `DOWNGRADE_REFUSED` (verifier profile and signature downgrades) and the unavailable-authority refusal tests.
- Amendments, approved by the owner, subject to semantic equivalence and consumer compatibility (verified): `APPROVER_NOT_REGISTERED` to
  `HUMAN_NOT_REGISTERED`; `APPROVER_NOT_RECORDED` to `APPROVAL_NOT_FOUND`, with the revoker mismatch kept as `PRINCIPAL_MISMATCH`; and
  `CORE_TRUST_UNAVAILABLE` to `APPROVAL_AUTHORITY_UNAVAILABLE`. Consumer compatibility: the engine's Core-backed suites and the SDK
  (which forwards the server code) use the emitted names; no consumer depends on the draft names.
- Consistency: the Python SDK forwards the server's code unchanged (`LifecycleRefused(code)`), so it needs no separate mapping. The SDK
  refuses the retired Ed25519-only format with `DOWNGRADE_REFUSED` (`python/aigov_py/trusted/hybrid.py`).
