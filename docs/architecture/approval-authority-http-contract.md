# Approval authority: Core HTTP contract and linearization (draft, 2026-12-29)

Status: IMPLEMENTED in Core and validated (see `separation-closure-report.md`). This file is the contract of record, reconciled with the
approved decisions in the "Reconciliation (2027-01-01)" section at the end. Where the text below and that section differ, the section governs.
The draft text is kept for history; both historical commits (d7a54b1c, 37df62f1) remain reachable.
Scope: the authoritative approval and authorization interfaces that the Compliance Engine (CE) calls. Companion to
`core-compliance-boundary.md`. Owner decision: CE must not authorize, consume or revoke approvals, and must not hold Core
signing keys. Core implements the interfaces below with its existing primitives.

## 1. Current state (verified against origin/staging 1ef55747 and CE origin/staging 0f3e64a5)

### 1.1 Interfaces CE calls that Core does not serve
| CE call site | Method and path | Purpose | Core route? |
|---|---|---|---|
| `hybrid_promotion_http.rs:185` | POST `/approvals` | Record a human approval forwarded with an identity assertion | No |
| `hybrid_promotion_http.rs:224` | POST `/authorizations` | Obtain a hybrid authorization for a recorded approval | No |
| `approval_requests.rs:974` | GET `/approvals/{approval_id}` | Read `revoked` for a recorded approval | No |
| `approval_requests.rs:1036` | POST `/approval-revocations` | Revoke an approval for a verified human | No |
| `aigov_api.rs:1787` | GET `/evidence-records/{run_id}` | Read a run's records for evidence and summaries | No |

Core's route table on staging (`rust/src/aigov_api.rs`, `build_router`) registers `/evidence`, `/governance-preview`, `/bundle*`,
`/execution-authorizations/{run}/{auth}/status`, `/compliance-summary*`, `/api/export/{run}`, `/verify*`, and the health routes.

### 1.2 Core primitives that exist but have no HTTP caller
`rust/src/pg_authorization.rs` and `rust/src/authorization_hybrid.rs` implement the protocol. Their only callers are the Phase 4
vector generator and PostgreSQL tests:
- `record_approval` verifies a hybrid `human_approval` and appends it as a `human_approved` event whose id is the approval id.
- `record_revocation` verifies a revocation and stores it in `authorization_revocations` (append-only).
- `load_revoked` returns the authorization ids revoked for a tenant, re-verifying each stored revocation.
- `append_authorized` verifies an authorization and appends the allowed event, consuming the approval in the same transaction.
- `authorization_hybrid::{build_authorization, sign_authorization, verify_authorization}` build and verify the hybrid artifacts.

### 1.3 Gaps found while verifying
G1. Core's `/evidence` never verifies a hybrid authorization and never calls `append_authorized`. A promotion carrying a hybrid
authorization therefore cannot be checked by Core's ingest path today.
G2. No identity-assertion verifier exists in Core. CE's gateway (`hybrid_promotion_http.rs`, `assertion_for_tool`) signs claims
(`iss`, `sub`, `aud`, `tenant`, tool and argument binding, times) with an Ed25519 identity-gateway key over a domain-prefixed canonical
JSON form. The vectors that Core is meant to share (`contracts/identity-assertion/canonical_vectors.json`) are absent from Core.
G3. The revocation read in `append_authorized` (`load_revoked`, on the pool) happens before the append transaction. A revocation
committed in that window is not seen by the append. `pg_authorization.rs` states this window; it is an open Phase 4 item and is
required to close before the HTTP surface is exposed (see 4.3).
G4. Core has no configured authorization signing key for hybrid artifacts. The existing `AIGOV_EXECUTION_AUTH_SIGNING_SEED_HEX` signs
the execution authorization format `aigov.execution_authorization.v2`, which is a different artifact.
G5. The pinned Core revision in CE (`rust/Dockerfile`, `CORE_REF=4fa1f328…`) predates the Phase 4 modules. It has no
`pg_authorization.rs` and no `authorization_hybrid.rs`, so CE cannot be validated against it for these interfaces at all.

## 2. Linearization point (verified in `rust/src/pg_ledger.rs`, `append_stamped`)
1. The tenant's `ledger_heads` row is taken `FOR UPDATE` (line ~363). This is the linearization point for every append of a tenant.
2. The database clock is read inside that lock, and the policy `check` runs on the run's events under the lock (line ~506).
3. If `consumes_approval` is set, the approval id is inserted into `approval_consumptions` in the same transaction. A unique violation is
   `ApprovalConsumed` (line ~541), and nothing is written.
4. The transaction commits (line ~609). The head row lock is released only at commit or rollback.

Required property: a revocation and an authorization for the same approval are ordered by this lock. Either the revocation commits
first and the append observes it, or the append commits first and the revocation is recorded after an authorization that was valid at
its linearization point. The second case is the documented behaviour (a consumed approval cannot be revoked; see 4.3).

## 3. Interface contract (the paths are the `/v1` paths of the reconciliation; see section 6)

Common to all endpoints:
- Service authentication: a tenant credential from the existing `AIGOV_API_KEYS_JSON` gate (`audit_api_key.rs`). The tenant is taken
  only from the credential, never from the body. Each request also names a principal (`AIGOV_PRINCIPALS_JSON`) with a role.
- Content type JSON, bounded body size (existing limits), request timeout (existing `TimeoutLayer`).
- Errors: `{"ok": false, "error": {"code": "<STABLE_CODE>", "message": "..."}}`. Stable codes are listed per endpoint.
- Fail closed: a missing or unreadable trust file, signing seed or identity-gateway key returns 503 with a stable code and writes nothing.

### 3.1 POST /approvals (records a verified human approval)
Request: `{ "promotion_payload": {...}, "approval": <signed hybrid envelope, purpose human_approval>, "identity_assertion": <Ed25519 claims + signature> }`.
Verification, in order, each refusal writes nothing:
1. Credential is an approver transport credential for the tenant.
2. Identity assertion: Ed25519 signature by a registered identity-gateway key; `aud` is the Core audience; `tenant` equals the credential's
   tenant; `tool` is `model_promoted`; `args` equals the argument binding of `promotion_payload`; time window valid.
3. The approval verifies (`authorization_hybrid::verify_approval`): profile `hybrid-v1` only (Ed25519 and ML-DSA-65 both required; a
   single-algorithm envelope is a downgrade and is refused), purpose and domain, tenant scope, the approver key trusted for the
   `human_approval` purpose, `approver_id` bound to the principal registered for the subject in the identity assertion, `tool_name` and
   `args_binding_hash` equal to the promotion's, and not expired at the authoritative time.
4. `record_approval` appends the `human_approved` event (event id = approval id). A duplicate of the same approval id is a duplicate
   event (idempotent replay returns the recorded hash, 200); a different approval under the same id is 409 `APPROVAL_ID_CONFLICT`.
Response 200: `{ "approval_id": "...", "record_hash": "...", "recorded": true|false }`.
Stable codes: `IDENTITY_INVALID`, `HUMAN_NOT_REGISTERED` (was `APPROVER_NOT_REGISTERED`), `APPROVAL_INVALID`, `APPROVAL_EXPIRED`,
`APPROVAL_ID_CONFLICT`, `DOWNGRADE_REFUSED`, `APPROVAL_AUTHORITY_UNAVAILABLE` (was `CORE_TRUST_UNAVAILABLE`), and `PRINCIPAL_MISMATCH`.

### 3.2 POST /authorizations (issues a hybrid authorization for a recorded approval)
Request: `{ "promotion_payload": {...}, "approval_id": "...", "run_id": "..." }`. Tenant from the credential only.
Verification:
1. The approval is recorded for the tenant (`human_approved` event with that id exists), not revoked (`load_revoked`), not expired.
2. The approval's `tool_name` and `args_binding_hash` equal the promotion's, and the approval's run equals `run_id`.
3. The approval is not already consumed. Issuance does not consume; consumption happens only at commit (3.3).
Issuance: `build_authorization` with the action, the approval id, the tenant, a short validity window (existing TTL configuration), and a
fresh authorization id. `sign_authorization` with the Core authorization signing key (new, see 4.4). The issued artifact is returned,
and nothing is appended to the ledger.
Response 200: `{ "authorization": <signed hybrid envelope>, "approval_id": "...", "expires_at_utc": "..." }`.
Stable codes: `APPROVAL_NOT_RECORDED`, `APPROVAL_REVOKED`, `APPROVAL_EXPIRED`, `APPROVAL_ALREADY_CONSUMED`, `BINDING_MISMATCH`,
`SIGNING_UNAVAILABLE`.

Note: issuance can succeed for one approval more than once within its validity. Only one commit can consume it (3.3), so a second
authorization is harmless but reported as the consumption refusal at commit.

### 3.3 Commit of an authorized event (through POST /evidence)
`/evidence` is only the commit boundary for a promotion that already has an approval and Core-issued authorization. It is not the
interface for recording a human decision or revocation. A promotion event carrying `authorization` and `approval` is accepted only
when `event_type = model_promoted` and both artifacts are present. Core calls `append_authorized` (see 4.3). Replays and second uses
fail at the database with `APPROVAL_CONSUMED` (HTTP 409) and write nothing. A duplicate event id is `DUPLICATE_EVENT_ID` (HTTP 409).
Requests without a valid hybrid authorization for a `model_promoted` event are refused. This is the only path by which a promotion
consumes an approval.

### 3.4 POST /approval-revocations
Request: `{ "approval_id": "...", "reason": "...", "identity_assertion": {...} }`. The identity assertion is bound to the approval id
(the binding that CE computes as `revocation_binding(approval_id)`, to be specified exactly with the vectors in G2).
Verification: identity assertion as in 3.1; the human is the principal that recorded the approval; the approval is not consumed (a
consumed approval is not revocable: 409 `APPROVAL_CONSUMED`); a revocation for this approval is not already recorded (idempotent: a
repeat returns `revoked: true` without a second write).
Storage: `record_revocation` builds a `aigov.authorization_revocation.v1` artifact signed by a Core key, stored append-only.
Response 200: `{ "revoked": true, "approval_id": "...", "recorded": true|false }`.
Stable codes: `IDENTITY_INVALID`, `APPROVAL_NOT_FOUND` (was `APPROVER_NOT_RECORDED` for a missing approval), `PRINCIPAL_MISMATCH` (for a
revoker who is not the recorded approver, a distinct refusal kept on purpose), `APPROVAL_CONSUMED`.

### 3.5 GET /approvals/{approval_id}
Returns the approval's state as Core knows it: `{ "approval_id": "...", "tenant": "...", "recorded": true, "revoked": <bool>,
"consumed": <bool>, "expires_at_utc": "...", "record_hash": "..." }`. `revoked` is computed through `load_revoked` at the read time.
404 `APPROVAL_NOT_FOUND` when the approval is not in the credential's tenant (cross-tenant ids are indistinguishable from absent ones).
CE derives its approval status from this response. It must not derive authority from its own copy.

### 3.6 GET /evidence-records/{run_id}
Returns the run's records with their record hashes in ledger order, read from the tenant's ledger in one snapshot (`chain_snapshot` /
`read_records`). 404 with code `run_not_found` when the run has no records, which CE already expects (`aigov_api.rs:1787`).
Historical records are returned as stored. Reading never authorizes anything.

## 4. Security invariants and where each is enforced
4.1 Service authentication: tenant API key gate (existing) plus principal role check per endpoint. A machine credential cannot record a
human approval or revoke (existing test: `a_machine_credential_cannot_record_a_human_approval_or_a_forged_approver`).
4.2 Tenant and principal binding: tenant from the credential; approver principal from the identity assertion, checked against the
approval's `approver_id`; cross-tenant ids yield the same absent response.
4.3 Revocation under the lock (required before 3.2/3.3 are exposed). Move the `load_revoked` read into the `append_stamped` transaction,
after the head lock and before the consumption insert, using the same connection. The check then sees every revocation committed before
the lock was taken, and a revocation that commits after the lock waits for the append to finish. Implementation: `append_stamped` gains
an async pre-append check that receives the transaction. Test: a concurrent revoke and consume on the same approval yields exactly one
outcome, and the ledger never contains a consumption of a revoked approval.
4.4 Signing keys: a Core authorization signing key (hybrid, ML-DSA-65 and Ed25519 seeds from a 0600 file, configured in
`AIGOV_AUTHORIZATION_SIGNING_SEED_FILE`), separate from the execution authorization key and from the checkpoint key. CE holds no
Core key. A missing key is `SIGNING_UNAVAILABLE` (fail closed), never a fallback to another key.
4.5 Replay protection: approval single use through `approval_consumptions`; authorization ids are unique; event ids are unique per
tenant (existing `DUPLICATE_EVENT_ID`).
4.6 Idempotency: `/approvals` and `/approval-revocations` replay returns the recorded result. A different body under the same id
is 409. No request creates a second authorization, consumption or ledger entry on retry.
4.7 Downgrade resistance: `hybrid-v1` only; any other profile, a missing ML-DSA-65 signature, or an Ed25519-only artifact is refused.
4.8 Temporal validity: all checks use one authoritative time sample taken inside the lock for commits, and a verifier-supplied key time
for key validity (existing `Times`).
4.9 Fail closed: any unreachable trust file, key or database read refuses and writes nothing. CE never falls back to a local decision.
4.10 Historical approvals: approvals recorded before this contract are read-only. They can be shown (3.5, 3.6) but cannot be used by
3.2 or 3.3 unless they carry a hybrid envelope recorded under this contract. Legacy approvals are identified by their `approval_kind`
(`legacy`) and are refused for new authorization.

## 5. Ambiguous outcomes
- If `/authorizations` is lost in transit, a retry issues another authorization for the same approval: no ledger change, no consumption.
- If `/evidence` (commit) is lost after the database commit, a retry with the same event id returns `DUPLICATE_EVENT_ID` and does not
  consume again. CE must treat that as "committed" only after reading the record back (3.6), not as a failure.
- If `/approvals` is lost after commit, a retry returns the recorded hash (idempotent replay).

## 6. Versioning

The interface is served under the `/v1` prefix (`approval_api.rs`: `/v1/approvals`, `/v1/approvals/{approval_id}`, `/v1/authorizations`,
`/v1/approval-revocations`, `/v1/evidence-records/{run_id}`). The Compliance Engine's production callers use the same `/v1` paths at its
pinned revision (`rust/src/hybrid_promotion_http.rs`, `rust/src/approval_requests.rs`).

The draft of this section required unversioned compatibility aliases until CE had migrated and its pinned revision was validated. Both
conditions now hold. The unversioned aliases are withdrawn: Core serves no unversioned approval route, and no unversioned caller remains at
either pinned revision. This is recorded as an amendment in the reconciliation section. A future change of version keeps the `/v1` paths
until a validated migration of CE replaces them.

## 7. Work required, in order (historical: all items are complete; see the closure report, W1 to W8)
W1. Identity-assertion verifier and shared canonical vectors (G2). Tests from the vectors, both directions with CE's canonicalisation.
W2. Authorization signing key configuration and fail-closed startup (4.4).
W3. Revocation under the ledger lock (4.3), with the concurrent test.
W4. Endpoints 3.1 to 3.6, each with refusal tests for every stable code above. Human decisions and revocations must use their dedicated
    endpoints. Do not route either operation through `/evidence`.
W5. `/evidence` commit path for `model_promoted` with a hybrid authorization (3.3, G1).
W6. CE: align calls to the final paths and error codes; remove nothing that is user-facing; keep historical approvals read-only.
W7. Pin CE to the Core merge commit that passes W1 to W5; update `rust/Dockerfile` `CORE_REF` only then.
W8. Validation: Core unit and PostgreSQL tests; the CE Core-backed suites against a real Core built from the pinned SHA; cross-repository
    security matrix (cross-tenant, cross-principal, expired, revoked, concurrent consumption, duplicate, conflicting idempotency key,
    ambiguous outcome, Core unavailable, legacy bypass, unauthorized signing).

## 8. Capacity needed to implement and test (estimate)
A Core build with its test binaries at debug information off needs about 1.2 GiB of build output, and a PostgreSQL test cluster about
0.2 GiB. The CE test build needs about 1.2 GiB. Shared free space must stay above the 8 GiB reserve throughout, so about 2.5 GiB of free
space above the reserve is needed before W1 begins. On 2026-12-29 free space was 7.5 to 9.4 GiB and falling because of other processes.

## Reconciliation (2027-01-01)

This section governs over the draft text above.

1. **Status.** The contract is implemented in Core. W1 to W8 are complete (`separation-closure-report.md`). The draft's "none started" in
   section 7 is historical.
2. **Paths (section 6).** The served paths are the `/v1` paths. The unversioned aliases are withdrawn, with the evidence in section 6.
3. **Refusal codes (approved by the owner, subject to semantic equivalence).** `APPROVER_NOT_REGISTERED` is `HUMAN_NOT_REGISTERED`.
   `CORE_TRUST_UNAVAILABLE` is `APPROVAL_AUTHORITY_UNAVAILABLE`. `APPROVER_NOT_RECORDED` is `APPROVAL_NOT_FOUND`, with the revoker mismatch kept
   as `PRINCIPAL_MISMATCH`. The full mapping and its pins are in `approval-authority-refusal-codes.md`.
4. **Fail closed (section 3, common).** A missing or unreadable trust, signing seed or identity-gateway key is refused at startup, before any
   request is served. A configured authority that cannot answer returns 503 `APPROVAL_AUTHORITY_UNAVAILABLE` or `SIGNING_UNAVAILABLE` and writes
   nothing. A trust file is a signed trust manifest, verified and anchored (ADR `adr-trust-manifest.md`), not a bare file.
5. **Human decisions and revocations** use their dedicated endpoints and never `/evidence` (section 7, W4). Generic `human_approved` evidence is
   refused in every tenant (`APPROVAL_LIFECYCLE_REQUIRED`, Decision B).
6. **Stripe.** This contract does not cover billing. The Stripe test-mode suite is outside the separation gate (`stripe-scope-amendment.md`).

