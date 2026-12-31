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

## 2. The 27 dependent test files

Dependency set: every file under `python/tests` that names a retired module or helper
(`retired-dependent-files.txt` in the scratchpad). Running the set after removing the modules gave 17 collection errors, all from the
removed imports. The other ten import helpers or run without the removed names.

| File | Dispositions and evidence |
|---|---|
| `test_key_registry.py` (25) | **retire**, proposed: the v2 registry. Invariants to map to `crypto_trust` vectors and `test_trusted_executor_hybrid.py` |
| `test_registry_attacks.py` (22) | **retire**, proposed: registry log, anchor and trust-file attacks. Replacement invariant: the trust file is operator-provided and each authorization verifies against it (hybrid suite) |
| `test_registry_migration.py` (8) | **retire**: v1-to-v2 registry migration, which no longer exists |
| `test_registry_postgres.py` (7) | **retire**: the registry anchor in PostgreSQL |
| `test_registry_fixture.py` (3) | **retire**: cross-language fixture of the v2 registry |
| `test_trust_anchoring.py` (15) | **retire**: registry anchoring |
| `test_trust_root_lifecycle_dpv.py` (4) | **retire**: trust-root lifecycle of the registry |
| `test_trust_root_rotation_dpv.py` (10) | **retire**: trust-root rotation of the registry. Rotation of the hybrid trust is covered by `test_key_rotation_regressions.py` (rewritten) |
| `test_authorization_registry.py` (9) | **retire**: authorizations verified through the v2 registry |
| `test_key_admin_cli.py` (9) | **retire** with `key_admin.py` |
| `test_issuance_cross_process.py` (1) | **retire**, proposed: issuance across Core processes during rotation |
| `test_cross_organization_key_trust.py` (1) | **retire**, proposed: independently pinned roots of the registry |
| `test_partner_consumer_verify.py` (6), `partner/consumer_verify.py` | **retire**, proposed: a partner verifying the registry handoff |
| `test_adversarial_review_dpv.py` (17) | **review each test**: the G13 adversarial suite mixes registry bypasses (retire) with trust-boundary bypasses that still apply (retarget) |
| `test_executor_lifecycle.py` (44) | **retarget**, not retire. Store tests (migration, history, transitions, lines ~92-383) do not sign and only need the import fixed. Execution lifecycle tests (crash, recovery, race, lines ~384-790) keep their invariants on the hybrid stand-in. Reconciliation tests (lines ~874-1160) retire with `reconcile.py`. Operator CLI reconciliation (~1163-1260) retires. Performer idempotency and materialized-argument tests (~1261-1321) retarget |
| `test_distributed_executor_pg.py` (10) | **retarget**: the PostgreSQL executor store across processes keeps its invariants on the hybrid executor |
| `test_governance_http.py` (10) | **review**: signed governance with a signed key registry (retire) and HTTP policy bundles (retain) |
| `test_agent_reference_core.py` (10) | **retarget**: trusted-execution regression for the agent reference |
| `test_smolagents_adapter.py` (16) | **done**: migrated; passes in the pinned environment |
| `test_trusted_sdk.py` | **done**: migrated |
| `_lifecycle_harness.py`, `_registry_world.py`, `_registry_fixture.py`, `_legacy_v1_keys.py`, `_distributed_worker.py`, `governance_fixture.py` | **retarget or retire with their tests**. Helpers have no independent invariants |

Counts are the number of test functions counted from the source with `grep '^def test_'`, not from a run. The per-test mapping (each
retired invariant to its replacement test) is **not written**. It must be completed for every file before the file is deleted.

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

## 4. Not yet executed

- Core Rust gates at the final SHA (default, opt-in, two-volume, Compliance Engine full regression).
- Skipped-test disposition across the Python suite (81 skips in the executor-dependent set).
- W4 reconciliation (`DOWNGRADE_REFUSED`, `CORE_TRUST_UNAVAILABLE`, `APPROVER_NOT_REGISTERED`, `APPROVER_NOT_RECORDED`, `SIGNING_UNAVAILABLE` fault injection).
- Approval revocation through the lifecycle, and the CLI and examples.
- Row 19, `CORE_REF`, W1-W8 and the closure report. None may close before the items above.
