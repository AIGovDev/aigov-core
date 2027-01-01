# Decision A cleanup: inventory, dispositions, and status

Status: inventory complete, cleanup not started in code. Baseline: Core `9b30fd2f`. Nothing in this document has been merged,
pushed, or released. Each disposition below states its evidence level: **confirmed** (read in the code or run), or **proposed**
(read from the file's header and names; the individual tests still need review before a disposition is final).

## 1. The local authorization-signing fallback

### Core (Rust)

| Location | What it does | Status |
|---|---|---|
| `rust/src/execution_authorization.rs` | Legacy Ed25519 execution-authorization signer (`AIGOV_EXECUTION_AUTH_SIGNING_SEED_HEX`, registry mode `AIGOV_KEY_REGISTRY_PATH`). | confirmed |
| `rust/src/execution_authorization.rs` `init_from_env` | Loads the legacy seed or registry at boot. A configured seed is held by the Core process. | confirmed |
| `rust/src/aigov_api.rs` ~1040 | `let issuance_eligible = false;` hardcoded. The branches that would issue legacy authorizations (~1044-1075, ~1323-1331, ~1559-1568) are dead. | confirmed |
| `rust/src/aigov_api.rs` ~312-316 | Refuses startup only when legacy mode is enabled without principals. Does not refuse a legacy seed. | confirmed |

Decision: Core refuses to start when any legacy variable is set (`AIGOV_EXECUTION_AUTH_SIGNING_SEED_HEX`, `AIGOV_KEY_REGISTRY_PATH`,
`AIGOV_KEY_REGISTRY_TRUST_FILE`, `AIGOV_KEY_REGISTRY_ANCHOR_URL`, `AIGOV_EXECUTION_AUTH_SIGNING_SEEDS_DIR`), and the dead branches and the
legacy signer are deleted. **Not done.** It needs Core Rust tests and a Compliance Engine harness change, because
`tests/core_process_support.rs` in the CE repository sets the legacy seed on every Core it starts.

### SDK (Python, `python/aigov_py/trusted`)

| Module | Lines | What it does | Disposition |
|---|---|---|---|
| `keys.py` | 883 | v2 Ed25519 key registry (purposes, lifecycle, signed log) | **retire** (confirmed: a signing registry; executor and integration no longer import it) |
| `signers.py` | 135 | `LocalEd25519Signer`: a local signing provider inside the SDK | **retire** (confirmed: the local signing fallback Decision A prohibits) |
| `key_admin.py` | 167 | operator CLI for `keys.py` | **retire** with `keys.py` |
| `legacy_v1.py` | 111 | replay of the v1 registry log | **retire** |
| `registry_anchor.py` | 177 | anchor for the registry log | **retire** (proposed; only tests import it) |
| `authorization.py` | 83 | v1 Ed25519 verifier (`verify_authorization_signature`, `..._with_registry`) | **retire the verifier**, keep `Refused` and `CLOCK_SKEW_SECONDS` (confirmed: the executor, the hybrid module and the integration use only those two) |
| `reconcile.py` | 244 | reconciler Ed25519 registry; `sign_evidence`, `apply_reconciliation`, `sign_escalation` | **retire** (confirmed: a second signing system whose signed evidence can change execution state). `store_admin.py` imports from it (confirmed), so that import goes with it |

Consequence, stated as a compatibility limitation: an operation whose outcome is unknown stays `outcome_unknown` until a
Core-verifiable reconciliation contract exists. No signed reconciliation path is retained.

Production consumers that stay: `executor.py`, `hybrid.py`, `integration.py` and `evidence.py` use `Refused` and the clock constant.
`policy_bundle_signing.py` (outside `trusted`) is a policy-bundle signer for a different artifact and is not an authorization signer;
it is retained as a legitimate cryptographic utility, with its own tests.

## 2. The dependent test files: final dispositions

The set was every test file under `python/tests` that named a retired module or helper. Dispositions below are final for the files
removed in the Workstream 3 commit. "Gap" means the retired invariant has no replacement in the hybrid contract. A gap is recorded, not
claimed as covered.

### Retired with the registry (deleted)

| File | Tests | Invariant | Replacement or gap |
|---|---|---|---|
| test_key_registry.py | 25 | purpose separation; wrong purpose refused | `test_trusted_executor_hybrid.py::test_an_authorization_signed_under_another_purpose_is_refused` |
| | | ordinary rotation keeps history trusted; post-compromise signature untrusted; pre-compromise uncertain | `test_key_rotation_regressions.py` (survives rotation; refused after compromise; refused by default before it; history verifiable) |
| | | operator authority, forged or replayed operator requests, stale versions | **gap**: the hybrid contract has no online operator flow. Trust is an owner-only file |
| test_registry_attacks.py | 22 | substituted log, anchor, rollback, deleted or reordered events | **gap**: the trust file is not anchored (see section 4) |
| | | replayed authorization; old authorization after rotation | `test_lifecycle_harness` single-use tests; `test_key_rotation_regressions.py` |
| test_registry_migration.py | 8 | v1 to v2 registry migration | retired: no registry format exists to migrate |
| test_registry_postgres.py | 7 | PostgreSQL anchor, concurrent revocation under the row lock | **gap**: no anchor (section 4) |
| test_registry_fixture.py | 3 | cross-language fixture of the v2 registry | retired with the registry; the hybrid trust digest is covered by the crypto vectors in `python/tests` (to verify) |
| test_trust_anchoring.py | 15 | trust file version anchored; rollback and substitution refused | **gap** (section 4) |
| test_trust_root_lifecycle_dpv.py | 4 | rollback, substitution and tamper of an exchanged log | **gap** (section 4) |
| test_trust_root_rotation_dpv.py | 10 | root rotation, retirement cutoff, unpinned extension | rotation of the execution key: `test_key_rotation_regressions.py`. Root rotation and retirement cutoffs: **gap** |
| test_authorization_registry.py | 9 | current key verifies; pre-rotation authorization verifies; compromise; uncertain; tamper; cross-purpose | `test_key_rotation_regressions.py`, `test_trusted_executor_hybrid.py`. Stale registry instance and anchor disagreement: **gap** |
| test_key_admin_cli.py | 9 | operator tool lifecycle, owner-only seed files | retired with the operator tool |
| test_issuance_cross_process.py | 1 | rotation during issuance across three processes | `test_distributed_executor_pg.py` (executor side). Issuance across Core processes is a Core-side property: **to verify** in the Rust suite |
| test_cross_organization_key_trust.py | 1 | independently pinned roots exchanged between organisations | **gap**: no cross-organisation trust exchange in the hybrid contract |
| test_partner_consumer_verify.py (+ partner/consumer_verify.py) | 6 | a second organisation verifies a handoff without supplier keys | **gap** (as above) |
| test_adversarial_review_dpv.py | 17 | epoch checks (registry concept); signature domain; other key; operator identity and revocation; trust-file permissions; nonce replay | epoch: retired concept. Domain and other key: hybrid suite. Replay: lifecycle single-use. Trust-file permissions and operator identity: **gap** |
| test_governance_http.py | 10 | signed registry governance over HTTP | retired. Policy-bundle HTTP paths survive in `test_policy_hybrid_interop.py`, `test_security_isolation.py` and `test_staging_e2e.py` |
| test_governance_activation_kill_dpv.py, test_policy_activation_crash_dpv.py, test_shared_traces_approval_dpv.py | (not counted) | policy activation, kill switch, crash consistency, shared traces | **gap**: hybrid authorization carries no policy revision; activation consistency is not re-expressed |
| _registry_world.py, _registry_fixture.py, _legacy_v1_keys.py | helpers | | retired with their tests |

### Retired with the signed reconciler (removed from test_executor_lifecycle.py)

Signed reconciliation changed an execution's recorded outcome on the strength of a reconciler's signature. It is retired, and no
signed path replaces it. The tests removed were: valid evidence reconciles, forged evidence rejected, altered evidence rejected, an
unlisted reconciler rejected, evidence bound to another execution rejected, the same evidence applied twice rejected, a not-executed
finding, evidence observed before the reservation or in the future rejected, reconciliation interrupted before commit, a signed
escalation, the reconciliation domain separated from the authorization domain, and the operator command that reconciles.
Replacement: none. An unknown outcome stays `outcome_unknown` and is never settled from an unverified claim.

### Retargeted and kept

- `test_executor_lifecycle.py`: 46 tests on the hybrid contract. Store, crash, recovery, race and single-use invariants are kept.
- `test_distributed_executor_pg.py`: 10 tests on the hybrid contract, against PostgreSQL.
- `test_trusted_sdk.py`, `test_smolagents_adapter.py`, `test_trusted_executor_hybrid.py`, `test_trusted_core_e2e.py`,
  `test_key_rotation_regressions.py`: the hybrid contract, migrated or new.

### Pending migration (consumer suites, WS4)

- `test_agent_reference_core.py` (examples; uses the retired approver actor and the v1 domain)
- `test_customer_pilot.py` (uses the retired approver actor)
- `test_customer_integration.py` (uses a write tool that Core does not authorize; the configuration now refuses it)

These are excluded from the default run with an explicit reason until migrated. They are not counted as passing.

### Compliance Engine

- `python/tests/test_core_ce_process_integration.py` (CE repository, commit `ff6e47be`): retired. Its five client-protocol tests
  (malformed response, incompatible version, non-AIGov server, timeout, non-loopback address) are a **gap** until re-expressed over
  hybrid artifacts.

## 3. Phase 4 scope (recovered, not started)

Source: the owner's record of 2026-12-29 (`phase4-deferred-until-core-ce-separation`) and the separation gap analysis
(`core-ce-separation-gap-analysis-2026-12-29.md`). Phase 4 is hybrid authorizations, approvals, revocation race and runtime
integration. Its open items at that date:

1. HTTP ingest wiring.
2. Revocation race: revocation is read before the append, not under the ledger head lock.
3. Mutation sweep over the Phase 4 artifacts.
4. Closure report.

It starts only after architectural closure (W1-W8 and row 19), and only after the separation plan items 1-7 in the gap analysis.
`docs/security/POST_QUANTUM_MIGRATION_ROADMAP.md` uses the name "Phase 4" for historical re-sealing, and `docs/project/roadmap.md`
uses it for the policy engine. Those are different programmes and are not this task list.

## 4. Open security gaps (not covered by the hybrid contract)

These are not claimed as covered. Each needs a decision or a contract element before it can close.

1. **Trust file is not anchored.** The registry anchored its log in PostgreSQL, so a rolled-back or substituted registry was refused.
   The hybrid trust file (`aigov.crypto_trust.v3`) has no version anchor: a rollback or substitution of the file is detected by
   nothing in Core or the executor. Confirmed: `crypto_trust.rs` and `crypto_trust.py` define no trust-file anchor; the only anchor
   is the ledger anchor. Protection today is the owner-only file and deployment control. Closing this needs a contract element
   (for example, a trust version recorded in the ledger and checked on load). It is a decision for the owner, not a test.
2. **No operator or key-administration flow.** The hybrid contract has no online key registry. Rotation is a new trust file.
   Operator authority, forged or replayed operator requests, and stale versions have no replacement.
3. **No cross-organisation trust exchange.** The partner handoff and independently pinned roots have no hybrid equivalent.
4. **Policy revision is not bound to authorization.** The hybrid authorization carries no policy revision, so supersession of a
   policy during issuance has no replacement.
5. **Phase 4 revocation race.** The ledger reads authorization revocations before the append, not under the head lock. The
   formal refinement map does not model that read. See the strict expected failures in section 5.
6. **Unknown outcomes are never settled from an unverified claim.** A side effect whose outcome cannot be recorded is left as an
   unknown outcome and is never retried. No signed reconciliation path exists.

## 5. Reviewed dispositions in the Python suite

The file `python/tests/hybrid_migration_dispositions.json` is the single record. Its entries are enforced by `python/tests/conftest.py`:

- `skip` entries keep the test visible with its reason. A skipped test is not counted as passing.
- `xfail` entries are strict: the run fails if the test starts passing, so a fix is never silently absorbed.
- `module_exclusions` removes a module from collection, with its reason. It is not counted as passing.

Categories: `pending-phase4` (the test uses the retired consequential or approval path; re-express over the hybrid lifecycle in
Phase 4); `xfail` for the revocation-race drift; `xfail-none` for the retired-role case, which the Compliance Engine's
`core_principal_roles_http.rs` covers.

The exact count and the run logs are recorded in the closure report, not here, so that this document does not carry stale numbers.

## 6. Not yet executed


- Core Rust gates at the final SHA (default, opt-in, two-volume, Compliance Engine full regression).
- Skipped-test disposition across the Python suite (81 skips in the executor-dependent set).
- W4 reconciliation: resolved. `DOWNGRADE_REFUSED` is emitted; the draft names are amended to the emitted names (`approval-authority-refusal-codes.md`); `SIGNING_UNAVAILABLE` fault injection is tested (`signing_unavailable_http`). Historical text kept.
- Approval revocation through the lifecycle, and the CLI and examples.
- Row 19, `CORE_REF`, W1-W8 and the closure report. None may close before the items above.
