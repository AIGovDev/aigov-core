# Phase 4 execution record

Phase 4 starts only after verified architectural closure (`separation-closure-report.md`). Its scope is the recovered list in
`decision-a-cleanup-inventory.md`, section 3:

1. HTTP ingest wiring (the 68 Python tests whose disposition is `pending-phase4`, which send the retired consequential or approval
   path and must be re-expressed over the hybrid lifecycle).
2. Revocation race (the ledger reads revocations before the append).
3. Mutation sweep over the Phase 4 artifacts.
4. Closure report for Phase 4.

## Status

**Verdict: PHASE 4 NOT COMPLETE.** Item 2 is reconciled and validated. Item 3 is partly executed. Item 1 is blocked on an owner decision
(section "Fencing is not bound to the hybrid authorization"). Item 4 is this record. Nothing below is counted as complete beyond what is stated.

Validated at Core `15380f0c` (Rust tree `2992f3ec`), Compliance Engine CORE_REF `15380f0c`:

| Suite | Result | Source |
|---|---|---|
| Core default | 883 passed, 0 failed, 87 ignored | `cargo test --no-fail-fast` |
| Core PostgreSQL `authorization_pg`, `--include-ignored` | 19 passed, 0 failed | includes the repeat-revocation test |
| Python complete | 2108 passed, 0 failed, 87 skipped: 68 "Pending migration" (67 `pending-phase4` and 1 `pending-ws4` in `hybrid_migration_dispositions.json`), 4 retired, 15 environmental | `final-py-c.log`, `PY_C_EXIT=0` |
| Engine regression (release Core) | 725 passed, 1 failed, 7 ignored | `ce-c6.log`, `CE_EXIT=101` |
| Engine fault-injection test (fault build) | 1 passed | `signing_unavailable_http`, run against `target-fault` |

The engine's one release-build failure is `signing_unavailable_http`, which needs the fault build. It passes there, so the engine total is 726
passed, 0 failed. The earlier Python figure (2100 passed, 95 skipped) was run on `577e84f8`. Eight of its skips were
`test_f1_real_api_integration.py` "Test binary did not start within 10 s", a timing-dependent environmental skip. They pass on the final run.

| Item | Status | Evidence |
|---|---|---|
| 1. HTTP ingest wiring (68 "Pending migration" items) | **Not executed. Blocked.** 46 of the pending items are in fencing, failover and shared-trace suites, which assert that the authorization carries a fencing epoch and is refused after a transfer. The hybrid authorization does not bind that epoch (below). The remaining items need a shared hybrid commit helper and a two-core PostgreSQL harness, which is not yet written | `hybrid_migration_dispositions.json`; `fencing.rs` |
| 2. Revocation race | **Reconciled and validated.** The ledger reads the authorization and approval revocations under the head lock before the policy check (`rust/src/pg_ledger.rs`, lines 518 to 543). The formal map and its checker were reconciled to that order. The strict expected failures that recorded the drift are removed | `test_pg_refinement_map.py`, checker, extractor |
| 3. Mutation sweep over the Phase 4 artifacts | **Partly executed.** The refinement map's mutation tests (17, including the reconciled revocation-order mutant) run and pass. No sweep over the trusted executor's receipts or the fencing and shared-trace models has been run | `test_pg_refinement_map.py` |
| 4. Phase 4 closure report | This record. It does not declare Phase 4 complete | `approval-authority-contract-evidence.md` for sections 3.4 to 4.10 |

## Fencing is not bound to the hybrid authorization (blocker for item 1)

Verified in the source at `15380f0c`:

- `fencing::epoch_for_issuance` is defined and has no caller.
- `fencing::executor_accepts_epoch` has no caller.
- The only fencing check is on the status endpoint (`aigov_api.rs` around line 741). It reads `payload.fencing_epoch` from a stored
  authorization. The hybrid issuance path never writes that field.

So on the hybrid path, a former holder can still issue an authorization after a transfer, and an executor is not told the epoch. The retired
execution-authorization path did carry the epoch, and it was removed. The fencing suites (`test_fencing_core_dpv`,
`test_shared_traces_fencing_dpv`, `test_fencing_isolation_dpv`, `test_fenced_target_dpv`, `test_failover_cycle_dpv`) test exactly that property.
Re-expressing them over the hybrid lifecycle without the binding would either fail or test something weaker, which the brief does not allow.

Binding the epoch means adding a field to the signed hybrid authorization payload, having the issuer read the current epoch, and having the
executor or the verification path check it. That changes the authorization contract that CE and the SDK verify. It is an owner decision, and
it is not started.

## Migration inventory and status

The 67 `pending-phase4` entries by module: shared-trace fencing 11, multi-host HTTP 9, PG durability 9, fencing core 6, PG failure matrix 6,
PG failover 4, shared-trace WAL 3, asymmetric partition 3, OIDC distributed 3, crash consistency 3, failover scenarios 2,
multi-host negative controls 2, and one each for approval single use across two processes, fencing isolation, failover cycle, fenced target,
PG restore and PG migration. Their reasons fall into 23 distinct texts. Most are the retired consequential event from an agent key
(`ROLE_NOT_PERMITTED`) or the retired generic approval event. None has been migrated yet.

The keyword split (46 fencing or failover-related, 21 other) is a rough grouping by reason and name. The fencing dependence is established
for the modules that import the fencing helpers, not for every item.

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

Item 1 is the bulk. Its first step is the owner decision on the fencing binding. Then each `pending-phase4` suite is re-expressed over the
hybrid lifecycle, one suite at a time, each with its own disposition change. Item 3 extends the mutation sweep to the other artifacts. Both need their own validation records.
