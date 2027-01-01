# Architectural separation: closure report

Status: **NOT CLOSED.** Row 19 is closed on its consumer side: supported consumers are migrated to the gateway boundary and historical
consumers are explicitly retired, which is not migration (evidence in the matrix, row 19). The separation still does not close, for three
reasons the closure conditions name: the final engine regression has 10 blocked tests (open item 1), W4 is partial, and W7 (the `CORE_REF`
move) follows closure. Phase 4 has not started.

Validated code: Core `f7aa0f71` (final Core tooling, on branch `feat/trust-manifest-startup`; the commits after it, up to `5124d5cd`,
change only Python test harnesses and documents), and the Compliance Engine branch `feat/ce-core-manifest-harness` at `6d8eaaea` (its Core-backed tests run against the
Core build above). The final validation logs and their exit codes are in `docs/architecture/validation-2027-01-01/README.md`.
## W1–W8: the authoritative definitions

Source: `docs/architecture/approval-authority-http-contract.md`, section 7 "Work required, in order" (branch `docs/approval-authority-http-contract`,
commit d7a54b1c, 2026-12-29). These are the programme's own definitions; they are not inferred.

| W | Definition (contract section 7) | State | Evidence |
|---|---|---|---|
| W1 | Identity-assertion verifier and shared canonical vectors (G2); tests from the vectors, both directions with the engine's canonicalisation | PASS | Core default suite; `py-vectors-5b96.log` (69 passed); engine `approval_identity_http` 21/21 |
| W2 | Authorization signing key configuration and fail-closed startup (4.4) | PASS | Core default (`authorization_keys` unit tests); the engine harness provisions per-purpose keys |
| W3 | Revocation under the ledger lock (4.3), with the concurrent test | PASS | Core `authorization_pg` (opt-in, all pass); two-volume rollback OK |
| W4 | Endpoints 3.1 to 3.6, each with refusal tests for every stable code | PARTIAL | Engine `w4_refusal_codes_pg` pins the codes listed in the previous stage; the rest are not pinned by a test (see the contract decisions below) |
| W5 | `/evidence` commit path for `model_promoted` with a hybrid authorization (3.3, G1) | PASS | engine `hybrid_promotion_e2e_pg` 1/1, `runtime_promotion_hybrid_pg` 1/1, `approval_lifecycle_http` 5/5 |
| W6 | Engine: align calls to the final paths and error codes; keep historical approvals read-only | PASS for the paths and codes; historical read-only is per Decision B | engine lifecycle and identity suites on `/v1` routes |
| W7 | Pin the engine to the Core merge commit that passes W1 to W5; update `CORE_REF` only then | NOT DONE (blocked by row 19). The pin is `4fa1f328`; an earlier move was reverted, see the pin section | The pin is `4fa1f328`. See the pin section |
| W8 | Validation: Core unit and PostgreSQL tests; engine Core-backed suites against a real Core built from the pinned SHA; the cross-repository matrix | PARTIAL | Core gates pass (final validation below). The engine regression passes 716 of 726 tests; 10 are blocked (open item 1), 7 are ignored by their own design |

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

## Contract decisions open for the owner (W4)

The contract names these stable codes; the implementation does not emit them. Each needs an owner decision: implement the code, or amend the
contract to the code the implementation emits. No test is written for a code the implementation does not emit.

- `DOWNGRADE_REFUSED`: the implementation refuses legacy authorizations with `LEGACY_AUTHORIZATION_RETIRED` / `HYBRID_AUTHORIZATION_REQUIRED`.
- `CORE_TRUST_UNAVAILABLE`: not emitted; a missing trust store currently surfaces as a startup refusal.
- `APPROVER_NOT_REGISTERED`: the implementation emits `HUMAN_NOT_REGISTERED`.
- `APPROVER_NOT_RECORDED` (revocation): the implementation emits `PRINCIPAL_MISMATCH` / `APPROVAL_NOT_FOUND`.
- `SIGNING_UNAVAILABLE`: emitted only if the issued authorization does not verify; a missing signing key fails closed at startup, so the code is not reachable at runtime.

## Decisions

- **Decision A (SDK identity boundary).** The key boundary holds: the gateway seed is read only by the engine's gateway route; the Python
  identity module only verifies; `docs/operations/sdk-identity-boundary.md` documents the trust model. The functional migration (row 19) is
  not done. See "Open items".
- **Decision B (generic evidence).** Implemented and validated. The approval lifecycle is the only writer of a human approval, and the
  lifecycle enforces the policy's approver allowlist (row 18, closed by `approval_allowlist_pg`).

## Open items

1. **Row 19: Decision A's functional migration.** The trusted SDK (`python/aigov_py/trusted/*`), the smolagents adapter, the CLI and the
   integration examples still send the retired form. Core refuses it explicitly, so they fail closed. The migration is a redesign of the
   trusted executor, which verifies an older authorization format than the hybrid authorization Core issues, plus a gateway endpoint the
   SDK can reach. Not started in a verified form.
2. W4: a refusal test for every stable code of the contract is not complete.
3. W7 and the pin: blocked by item 1.
4. The development policy of this repository (`policy.dev.json`) disables the approver allowlist. That is the development configuration;
   the allowlist is enforced in staging and production by the signed bundle. The test of row 18 runs under an enforcing development policy.

## Pin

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

## Phase 4

Phase 4 is deferred until the separation is complete (the programme's standing decision). No Phase 4 task has been started.

## Final validation (this stage)

All results are from the logs in `docs/architecture/validation-2027-01-01/`. Missing prerequisites are not counted as passes.

| Gate | Result |
|---|---|
| Core standard suite (`cargo test --no-fail-fast`) | exit 0; 901 passed, 0 failed, 86 ignored |
| Core PostgreSQL opt-in (`--ignored`) | 90 passed. The three failures were missing inputs, supplied and run: the enterprise test (DATABASE_URL), the ledger benchmark (output path) and the two-volume test (below) |
| Two-volume rollback gate (`scripts/two_volume_rollback.sh`) | exit 0, "two-volume-rollback: OK" |
| Complete Python suite (`python -m pytest python/tests`, every local prerequisite set) | exit 0; 2098 passed, 0 failed, 95 skipped, 2 xfailed. Of the 95 skips: 68 are dispositioned Phase 4 markers (the test sends a retired form and is pending the Phase 4 migration), 1 is a retired test, and 26 need external infrastructure this host does not have (external hosts, a live identity service, a Sigstore identity, a destructive-run switch). The 26 are not passes |
| Trust-manifest and identity-trust validation | `trust_anchor_pg` 5/5; `trust_manifest_startup_pg` 4/4; `trust_manifest_boot_pg` 1/1 (one child process per start); the verifier and startup unit tests (`trust_manifest`, `trust_manifest_startup`) |
| Supported gateway lifecycle (trusted SDK, real Core, PostgreSQL) | `test_trusted_core_e2e.py` 7/7 |
| Reproducible canonical quickstart | `examples/model-promotion-quickstart/quickstart.sh` exit 0, 4/4 checks, from a fresh venv |
| Container runtime (local image) | 16 passed |
| Interoperability (Rust binaries built locally) and smolagents adapter | 94 passed |
| Compliance Engine regression (`cargo test --no-fail-fast`, `AIGOV_REQUIRE_INTEGRATION=1`, against the Core build above) | 715 passed, 11 failed, 7 ignored. Of the 11: 10 are blocked by the missing signer command `approval-v2` (open item 1); 1 (`a_failed_signature_issues_nothing...`) needs the fault-injection Core and passes against it. Effective: 716 passed, 10 blocked, 7 ignored |

Ignored and dispositioned tests, by cause. Engine ignored (7): Stripe test mode and its database (4, need a Stripe test key), a performance
measurement (1), a JWKS single-flight test run on request (1), a benchmark (1). Core ignored: the PostgreSQL opt-in suites (86, run above).
The Phase 4 dispositions are in `python/tests/hybrid_migration_dispositions.json` and the retirement list is in
`python/tests/test_retired_consumers.py`.

## Open items (in order of effect on closure)

1. **Engine regression: 10 blocked tests, an owner decision.** The engine's identity-token tests call the Core test signer command
   `approval-v2`. That command exists only in Core commit `d68ee7d3` on branch `agent/core-p0-on-staging`, which also adds production
   behaviour (a tenant-scoped approval status read and a human-approval tenant check, in `aigov_api.rs`, `pg_authorization.rs`,
   `approval_evidence.rs`). Bringing it in expands the authorization scope, so it was not taken. Decide: (a) accept that behaviour into the
   final Core, with its own validation; or (b) amend the engine's identity-token tests to the contract this Core implements. Until then these
   10 tests are blocked, not passed.
2. **W4 refusal tests** for every stable contract code (unchanged from the previous stage).
3. **W7 and the pin.** `CORE_REF` stays `4fa1f328` until the closure conditions above are satisfied. It is not moved in this stage.
4. **Dead legacy issuance code.** The evidence-append branches are removed (`27c3bfcc`). `rust/src/execution_authorization.rs` still carries
   the unreachable Ed25519 signers (`Mode::EnvKey`, `Mode::Registry`, `plan_issuance`, `prepare`, `sign_prepared`, `sign_planned_at`,
   `IssuancePlan`). Startup refuses their configuration, so they cannot run. They are kept for one stage because the startup refusal names
   them; removal is the next Core change.
5. **Operational consequence of the trust anchor (ADR section 8).** A filesystem-mode Core with authorization configured must reach the
   deployment database to anchor its trust, and it fails closed without it. A rollback target therefore still needs the database. This is the
   intended behaviour; it is recorded here so that an operator does not expect a database-free rollback.
6. **Production gateway.** The gateways used in validation are test and demonstration stand-ins. No production gateway integration is
   claimed.
7. **Phase 4** starts only after verified architectural closure (items 1 to 3). It has not started.

## Trust file anchoring (closed in this stage)

The previous stage's open item "the trust file is not anchored" is closed: the authorization trust and the identity-gateway trust are
installed only from a trust manifest, verified under the pinned root and accepted against the PostgreSQL anchor at startup (ADR sections 11 and
12). The retired direct trust files are refused at startup. The residual limit is unchanged: a coordinated rollback of the database and the
manifest file together is not detected (ADR section 7).
