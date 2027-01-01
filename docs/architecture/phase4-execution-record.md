# Phase 4 execution record

Phase 4 starts only after verified architectural closure (`separation-closure-report.md`). Its scope is the recovered list in
`decision-a-cleanup-inventory.md`, section 3:

1. HTTP ingest wiring (the 68 Python tests whose disposition is `pending-phase4`, which send the retired consequential or approval
   path and must be re-expressed over the hybrid lifecycle).
2. Revocation race (the ledger reads revocations before the append).
3. Mutation sweep over the Phase 4 artifacts.
4. Closure report for Phase 4.

## Status

**Verdict: PHASE 4 NOT COMPLETE.** Item 2 is reconciled and validated. Item 3 is partly executed. Item 1 is not started. Item 4 is this
record. Nothing below is counted as complete beyond what is stated.

| Item | Status | Evidence |
|---|---|---|
| 1. HTTP ingest wiring (68 `pending-phase4` tests) | **Not executed.** The tests stay skipped with their reason. Re-expressing them over the hybrid lifecycle is a migration of each consumer suite and has not been done | `python/tests/hybrid_migration_dispositions.json`; the full suite skips 68 items as "Pending migration to the hybrid lifecycle (Phase 4 scope ...)" |
| 2. Revocation race | **Reconciled and validated.** The ledger reads the authorization and approval revocations under the head lock before the policy check (`rust/src/pg_ledger.rs`, lines 518 to 543). The formal map and its checker described the earlier order. They now model the two reads as operations of the approval check under the lock. The two strict expected failures that recorded the drift are resolved and their dispositions removed | Commit `7addbb67`; `python/tests/test_pg_refinement_map.py` 17 passed; the checker reports no errors on the unmodified inputs. Core PostgreSQL revocation tests (`authorization_pg`, opt-in) pass |
| 3. Mutation sweep over the Phase 4 artifacts | **Partly executed.** The refinement map's mutation tests (17, including the reconciled revocation-order mutant) run and pass. No sweep over the other Phase 4 artifacts (the trusted executor's receipts, the fencing models, the shared-trace models) has been run | `test_pg_refinement_map.py`; the 24 external and environmental skips in the full suite include the fencing and failover suites that need separate hosts |
| 4. Phase 4 closure report | This record. It does not declare Phase 4 complete | — |

## What the TLA model does and does not cover after item 2

The revocation reads are mapped to the existing `CheckPolicyAndApproval` action. The TLA model (`formal/PgAuthorizationTransaction.tla`)
is not changed. Its state does not carry revocation sets, so the model checks the ordering (the reads occur under the lock, before the
check) but not the revocation values. That gap is stated here, not claimed as covered.

## Open security gaps carried past closure

These are in `decision-a-cleanup-inventory.md`, section 4. They are not part of the closure matrix, and they remain open:

- Operator or key-administration flow (no online registry; rotation is a new trust file).
- Cross-organisation trust exchange.
- Policy revision is not bound to authorization.
- Unknown outcomes are not settled from a verified claim (no signed reconciliation path).

The trust-file anchoring gap (section 4, item 1) is closed by the trust manifest (ADR `adr-trust-manifest.md`, sections 11 and 12).

## Next steps for Phase 4

Item 1 is the bulk: each `pending-phase4` suite is re-expressed over the hybrid lifecycle, one suite at a time, each with its own
disposition change. Item 3 extends the mutation sweep to the other artifacts. Both need their own validation records.
