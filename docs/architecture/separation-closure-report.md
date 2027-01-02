# Architectural separation: closure report

> **Contract incorporation review (1 January 2027).** The original [approval authority HTTP contract](approval-authority-http-contract.md) from PR #740 is now preserved verbatim in this branch. See [the reconciliation and retained requirements](approval-authority-http-contract-reconciliation.md) for the current review, including unresolved original-contract equivalence questions. The earlier scoped declaration below is preserved as the programme's historical decision; the reconciliation does not authorize an unconditional closure, merge or deployment. **Owner directive (1 January 2027): all preceding mandatory contract requirements must be fulfilled and verified; no further waiver or narrowing is permitted.** PR #742 remains draft until these blockers and the Phase 4 conditions are satisfied. Current candidate pin and latest recorded evidence take precedence over earlier stage tables.

## Earlier scoped verdict: ARCHITECTURAL CLOSURE DECLARED

Declared at Core `7addbb67` (Rust tree identical to `e449e1c7`, the pinned revision; later commits change documentation, formal artifacts
and Python harnesses only), with the Compliance Engine at `b3f03cd3` (`CORE_REF = e449e1c7416cdd18b74b4b14e81125112412d204`).

The earlier scoped declaration recorded the following conditions as satisfied; it is not the current unconditional closure verdict:
- W1 to W8 are complete (`## W1–W8` below). W4 is complete with the owner-approved terminology amendments. W7 is complete: `CORE_REF` is moved
  to the validated revision. W8 is complete on the owner-approved scope amendment.
- Security matrix rows 1 to 19 pass. Row 19 is closed on its consumer side: supported consumers are migrated, historical consumers are
  retired (not migrated). Production gateway integration is not claimed.
- The engine regression passes 726 tests against the pinned Core. Four Stripe test-mode tests are excluded from the gate by the owner's
  scope amendment (`stripe-scope-amendment.md`, verified there), recorded as `NOT RUN — OUTSIDE SEPARATION CLOSURE SCOPE`.
- The owner-approved W4 terminology amendments are verified for semantic equivalence (`approval-authority-refusal-codes.md`).
- The pinned revision builds from a clean clone with `--locked` (binary SHA-256 recorded in `validation-2027-01-01/README.md`).

Scope of the declaration, stated so that it is not over-read:
- The declaration covers the separation's matrix rows and W1 to W8. It is not a production-readiness statement. Production billing release
  still requires a successful Stripe test-mode run.
- Four open security gaps are carried past closure, in `phase4-execution-record.md`, and are not claimed as covered: the operator flow, the
  cross-organisation trust exchange, the policy-revision binding, and the unknown-outcome reconciliation.
- Phase 4 is not complete (`phase4-execution-record.md`).


## W1–W8: the authoritative definitions

Source: [original contract](approval-authority-http-contract.md), section 7 "Work required, in order", originally drafted in commit d7a54b1c and recovered exactly from final PR #740 head 37df62f1. See the [reconciliation](approval-authority-http-contract-reconciliation.md) for current scope and outstanding original-contract questions. These are the programme's own definitions; they are not inferred.

| W | Definition (contract section 7) | State | Evidence |
|---|---|---|---|
| W1 | Identity-assertion verifier and shared canonical vectors (G2); tests from the vectors, both directions with the engine's canonicalisation | PASS | Core default suite; historical scratch log `py-vectors-5b96.log` (69 reported; not retained in this tree); engine `approval_identity_http` 21/21 |
| W2 | Authorization signing key configuration and fail-closed startup (4.4) | PASS | Core default (`authorization_keys` unit tests); the engine harness provisions per-purpose keys |
| W3 | Revocation under the ledger lock (4.3), with the concurrent test | PASS | Core `authorization_pg` (opt-in, all pass); two-volume rollback OK |
| W4 | Endpoints 3.1 to 3.6, each with refusal tests for every stable code | COMPLETE | `approval-authority-refusal-codes.md` maps every contract code to its emitted code and its pin; new Core tests `approval_authority_unavailable_http`, `human_approval_tenant_http` and the `DOWNGRADE_REFUSED` unit tests; engine `w4_refusal_codes_pg` and the other Core-backed suites |
| W5 | `/evidence` commit path for `model_promoted` with a hybrid authorization (3.3, G1) | PASS | engine `hybrid_promotion_e2e_pg` 1/1, `runtime_promotion_hybrid_pg` 1/1, `approval_lifecycle_http` 5/5 |
| W6 | Engine: align calls to the final paths and error codes; keep historical approvals read-only | PASS for the paths and codes; historical read-only is per Decision B | engine lifecycle and identity suites on `/v1` routes |
| W7 | Pin the engine to the Core merge commit that passes W1 to W5; update `CORE_REF` only then | Candidate pin moved; release/merge verification remains pending | CE candidate `b3f03cd3` pins `e449e1c7`; see reconciliation for original W7 wording |
| W8 | Validation: Core unit and PostgreSQL tests; engine Core-backed suites against a real Core built from the pinned SHA; the cross-repository matrix | PASS as recorded within owner-amended separation scope; no new run in this reconciliation | Engine 725 release-regression passes + 1 separately validated fault-injection test; 4 Stripe tests NOT RUN and outside separation scope; [validation logs](validation-2027-01-01/README.md) |

## W8 scenarios (contract section 7)

| Scenario | Evidence | State |
|---|---|---|
| cross-tenant | engine `approval_identity_db`, `approval_lifecycle_http` (another tenant's member cannot see or decide) | PASS |
| cross-principal | engine `core_principal_roles_http`; `approval_identity_http` (a requester cannot decide their own request) | PASS |
| expired | engine `approval_lifecycle_http` (`an_expired_approval_fails_closed_over_http`) | PASS |
| revoked | engine `approval_lifecycle_http` (`a_revoked_approval_authorizes_nothing…`); Core `authorization_pg` | PASS |
| concurrent consumption | engine `approval_lifecycle_http` (concurrent promotions consume once); Core `authorization_pg` | PASS |
| duplicate | engine `approval_lifecycle_http` (replay refused, `DUPLICATE_EVENT_ID`); `hybrid_promotion_e2e_pg` | PASS |
| conflicting idempotency key | engine `w8_scenarios_pg::a_conflicting_idempotency_key…` | PASS (added in this pass) |
| ambiguous outcome | engine `w8_scenarios_pg::a_lost_authorization_response…`; `approval_consistency_pg` (Core recorded, engine write failed) | PASS (added in this pass for the authorization case) |
| Core unavailable | engine `approval_consistency_pg::core_unreachable_changes_nothing…` | PASS |
| legacy bypass | engine `legacy_retired_pg` (PostgreSQL); Core `approval_before_authorization` (filesystem) | PASS |
| unauthorized signing | Core `identity_assertion` tests and vectors (a wrong key is refused); engine `core_promotion_gate_http` (forged approval) | PASS |

## Contract decisions for the owner (W4): resolved in the final stage

Superseded. Each item is now resolved as stated in `approval-authority-refusal-codes.md` (emitted or amended name, with its pin).

The contract names these stable codes; the implementation does not emit them. Each needs an owner decision: implement the code, or amend the
contract to the code the implementation emits. No test is written for a code the implementation does not emit.

- `DOWNGRADE_REFUSED`: the implementation refuses legacy authorizations with `LEGACY_AUTHORIZATION_RETIRED` / `HYBRID_AUTHORIZATION_REQUIRED`.
- `CORE_TRUST_UNAVAILABLE`: not emitted; a missing trust store currently surfaces as a startup refusal.
- `APPROVER_NOT_REGISTERED`: the implementation emits `HUMAN_NOT_REGISTERED`.
- `APPROVER_NOT_RECORDED` (revocation): the implementation emits `PRINCIPAL_MISMATCH` / `APPROVAL_NOT_FOUND`.
- `SIGNING_UNAVAILABLE`: emitted only if the issued authorization does not verify; a missing signing key fails closed at startup, so the code is not reachable at runtime.

## Decisions (earlier stage; see current reconciliation)

- **Decision A (SDK identity boundary).** The key boundary holds: the gateway seed is read only by the engine's gateway route; the Python
  identity module only verifies; `docs/operations/sdk-identity-boundary.md` documents the trust model. The functional migration (row 19) is
  not done. See "Open items".
- **Decision B (generic evidence).** Implemented and validated. The approval lifecycle is the only writer of a human approval, and the
  lifecycle enforces the policy's approver allowlist (row 18, closed by `approval_allowlist_pg`).

## Open items (previous stage: superseded)

1. **Row 19: Decision A's functional migration.** The trusted SDK (`python/aigov_py/trusted/*`), the smolagents adapter, the CLI and the
   integration examples still send the retired form. Core refuses it explicitly, so they fail closed. The migration is a redesign of the
   trusted executor, which verifies an older authorization format than the hybrid authorization Core issues, plus a gateway endpoint the
   SDK can reach. Not started in a verified form.
2. W4: a refusal test for every stable code of the contract is not complete.
3. W7 and the pin: blocked by item 1.
4. The development policy of this repository (`policy.dev.json`) disables the approver allowlist. That is the development configuration;
   the allowlist is enforced in staging and production by the signed bundle. The test of row 18 runs under an enforcing development policy.

## Pin (previous stage: superseded; candidate pin now e449e1c7)

The engine's `CORE_REF` is `4fa1f328` again. The pin was moved to `00642ac6` in engine commit `5f020fd1` and restored in `281aef67`, because
W7 moves the pin only after row 19 closes, and row 19 is open.

W7 requires the pin to follow a Core commit that passes W1 to W5 and only after row 19 closes. Row 19 is open, so the pin is restored to
`4fa1f328`. The earlier move to `00642ac6` departed from this sequence and is reverted. The gate evidence for `00642ac6` stays recorded
below, and the pin moves to the then-final Core commit when row 19 closes, with the gates run against that commit. W7 stays NOT DONE.

## Status at Core `00642ac6` (this stage)

Gates, run at `00642ac6` (Core) and `ff6e47be` (engine branch, against the Core binary built from `00642ac6`):

| Gate | Result |
|---|---|
| Core default | exit 0; 857 passed, 0 failed, 75 ignored |
| Core opt-in | exit 101; 74 passed, 1 failed: the two-volume test, which needs its script |
| Two-volume rollback script | OK |
| Python full suite (isolated environment, disposable PostgreSQL, release, fault-injection and interoperability binaries) | exit 0; 2083 passed, 104 skipped, 2 strict xfailed |
| Engine full regression | exit 0; 725 passed, 0 failed, 7 ignored |

Changes in this stage, with commits: Core startup refusal of retired signing configuration (`5d5b4123`); executor recovery binding fix
(`e9e94a4f`); SDK retirement of the local signing, v2 registry and signed reconciler (`b9d51e09`); reviewed dispositions for dependent
suites (`00642ac6`); engine harness and retired process module (`ff6e47be`); engine pin (`5f020fd1`).

Dispositions: `python/tests/hybrid_migration_dispositions.json` holds 71 entries (67 Phase 4 skips, 2 strict xfails, 1 retired-role skip, 1
consumer skip) and 3 module exclusions. Each carries its reason.

Still open, in order of effect on the claim of closure:

1. Row 19. The CLI, the examples and the MCP server still use the retired approval path or the legacy pinned key.
2. The trust file is not anchored. A rolled-back or substituted trust file is not detected. This needs an owner decision on a contract element.
3. W4: the refusal tests for every stable code are not complete, and `SIGNING_UNAVAILABLE` has no fault-injection test (a fault-injection
   build exists; no test drives that path). `CORE_TRUST_UNAVAILABLE` is refused at startup, which is fail-closed, but no runtime path emits it.
4. Core's dead legacy issuance code is unreachable and not yet deleted (`rust/src/aigov_api.rs`, `rust/src/execution_authorization.rs`).
5. Phase 4 has not started. Its authoritative list is in `docs/architecture/decision-a-cleanup-inventory.md`, section 3.

## Phase 4 (previous stage, superseded by the execution record)

Phase 4 is deferred until the separation is complete (the programme's standing decision). No Phase 4 task has been started.

## Final validation (earlier pass; latest Python log in the validation index)

Exact commands, exit codes and logs: `docs/architecture/validation-2027-01-01/README.md`. Missing prerequisites are not counted as passes.

| Category | Count and cause |
|---|---|
| Core standard suite | exit 0; 878 passed, 0 failed, 86 ignored |
| Core ignored (PostgreSQL opt-in, two-volume) | the 86 ignored run; the three inputs-dependent tests passed once their inputs were supplied (enterprise: DATABASE_URL; benchmark: output path; two-volume: `scripts/two_volume_rollback.sh`, exit 0) |
| Python complete suite | exit 0; 2098 passed, 0 failed, 95 skipped, 2 expected failures (xfailed) |
| Python skipped, 95, by disposition | 68 dispositioned Phase 4 ("pending migration to the hybrid lifecycle", the tests send a retired form); 1 retired test; 26 externally blocked (external hosts, a live identity or Sigstore service, a destructive-run switch, a Core image). The 26 are not passes |
| Python expected failures | 2, the strict xfails in `hybrid_migration_dispositions.json` |
| Engine regression (`AIGOV_REQUIRE_INTEGRATION=1`) | 726 passed, 0 failed, 4 not executed (Stripe test mode, needs a test key) |
| Engine, previously blocked | 10 tests (approval-v2); now pass |
| Engine, ignored, other | bench and performance (pass), single-team (pass) |
| Trusted lifecycle, real Core on PostgreSQL | 7/7 |
| Reproducible quickstart | exit 0, 4/4 |
| Two-volume gate | exit 0 |

Retirements and dispositions are kept separate from passes: retired consumers (`test_retired_consumers.py`, the CLI demo refusals), the
removed legacy-signer tests (27, listed in `legacy-signer-retirement.md`), and the Phase 4 dispositions. None of them is counted as a pass.

## Open items (previous stage, superseded by scope amendment and Phase 4 record)

1. **Four engine tests need STRIPE_TEST_SECRET_KEY (Stripe test mode).** They are the only unexecuted engine regression tests. Decide:
   (a) provide a Stripe test-mode key in a test environment, so the suite runs; or (b) amend the closure requirement to state that the
   billing tests are outside the separation's regression. Until one of them holds, closure is not satisfied and `CORE_REF` does not move.
2. **Operational: the trust anchor on rollback.** A filesystem-mode Core with authorization configured must reach the deployment database at
   startup (ADR section 8). A rollback target needs the database.
3. **Production gateway.** The gateways used in validation are test and demonstration stand-ins. No production gateway integration is claimed.
4. **Phase 4.** Starts only after item 1 is resolved and closure is verified. It has not started.

A documented conflict, for the owner's record: the contract's draft names (`CORE_TRUST_UNAVAILABLE`, `APPROVER_NOT_REGISTERED`,
`APPROVER_NOT_RECORDED`) are amended to the emitted names in `approval-authority-refusal-codes.md`. The owner reviews the amendment.


## Trust file anchoring (closed in this stage)

The previous stage's open item "the trust file is not anchored" is closed: the authorization trust and the identity-gateway trust are
installed only from a trust manifest, verified under the pinned root and accepted against the PostgreSQL anchor at startup (ADR sections 11 and
12). The retired direct trust files are refused at startup. The residual limit is unchanged: a coordinated rollback of the database and the
manifest file together is not detected (ADR section 7).

## Status update (2027-01-01): blockers to unconditional closure

The architectural closure declared above stands within its approved scope. Unconditional closure is not declared. This update records what
is verified, and what still blocks it. The owner's directive (`approval-authority-http-contract-reconciliation.md`) requires each mandatory
requirement of the HTTP contract to be satisfied and verified.

Pins and validation at Core `15380f0c` (Rust tree `2992f3ec`) and Engine `18db78c0` (CORE_REF `15380f0c`): see
`phase4-execution-record.md` for the exact suite results.

Verified in this update, with the fixes made here:
- Contract sections 3.4, 3.5, 3.6, 4.6, 4.7 and 4.10: evidence matrix in `approval-authority-contract-evidence.md`.
- Repeat revocation was not idempotent (a second row was written). Fixed at Core `15380f0c`.
- Historical approvals failed through verification, not an explicit refusal. Fixed at Core `15380f0c` (`APPROVAL_LEGACY_REFUSED`).

Blockers, in order of consequence:
1. **Fencing is not bound to the hybrid authorization.** The epoch is neither written nor checked on the hybrid path (`fencing.rs` has
   no caller for issuance or executor acceptance). This is an owner decision on the authorization contract. Not started.
2. **Section 4.6 deviation (revocation body).** A repeat revocation with a different reason returns `recorded: false`, where the contract's
   literal text asks for 409. The owner must either amend 4.6 or require the reason to be stored.
3. **Section 3.5 cross-tenant 404** and **section 4.10 HTTP evidence** are not yet tested at Core. They need the configured-authority
   PostgreSQL harness.
4. **Phase 4 item 1 (68 "Pending migration" items)** and **item 3 (mutation sweep beyond the refinement map)** are not done.
5. **W7**: the merge of the Core pin through PR #742 is not performed and verified. Merge is out of scope for this work.

Stripe: the four `stripe_real_test_mode` tests remain `NOT RUN — OUTSIDE SEPARATION CLOSURE SCOPE`. Production billing release still
requires them.

Verdict: architectural closure within scope, stands. Unconditional closure: **blocked** by items 1 to 5 above.

## Status update (2027-01-02): the blockers, after this round

Pins: Core `99615201` (Rust tree `a6b38b52`, CORE_REF), Compliance Engine `3ff8858e`. The Phase 4 record has the exact suite results.

Resolved in this round:
- **Fencing is bound into the hybrid authorization** (I5, I6): the epoch is in the signed payload, checked at commit, and by the SDK
  executor against the quorum. Tested against a real etcd quorum.
- **Revocation reasons (4.6)** are persisted and signed. An identical repeat is a replay; a different reason is a conflict (409).
- **Historical approvals (4.10)** are refused explicitly (`APPROVAL_LEGACY_REFUSED`), with HTTP evidence in the Engine's suite.
- **Cross-tenant status (3.5)** is tested over HTTP against a real Core (Engine suite).
- **Duplicate commits (a mandatory security regression)** no longer cause a side effect. The semantics are specified in `commit-semantics.md`.
- **Flakes:** the two environment-mutation flakes are fixed.

Still open (unconditional closure remains blocked):
1. **Phase 4 item 1:** 57 `pending-phase4` tests are not migrated. The largest group is the PostgreSQL durability, failover and failure-matrix
   suites, which need a hybrid replication fixture.
2. **Phase 4 item 3:** the mutation sweep covers the hybrid verifier, the revocation store and the SDK commit path. It does not cover
   `fencing.rs`, the rest of the executor, or the remaining Phase 4 artifacts.
3. **Contract 4.6, HTTP:** the 409 for a conflicting revocation is tested at storage, not end to end over HTTP.
4. **CI:** the Compliance Engine's CI does not enforce the integration gate (see the Phase 4 record). The maintainer must decide the
   workflow change.
5. **W7:** the merge of the Core pin through PR #742 is not performed. Merge is out of scope here.

External-infrastructure dependencies that the final run needed, recorded accurately: a PostgreSQL 16 server (`AIGOV_TEST_PG_ADMIN_URL`, local,
disposable), etcd (local binary, used by the suite's own cluster isolation), macOS `hdiutil` for the two-volume test, and Python packages
from the validated virtualenv. Nothing was paid for or deployed. No production credential was used.

Stripe: the four `stripe_real_test_mode` tests remain `NOT RUN — OUTSIDE SEPARATION CLOSURE SCOPE`. They are not a pass. Production billing
release still requires them, and no Stripe credential was requested or used.

Verdict: architectural closure within the approved scope stands. Unconditional closure is blocked by items 1 to 5 above.
