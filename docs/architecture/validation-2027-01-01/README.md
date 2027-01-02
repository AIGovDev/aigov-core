# Validation logs, 2027-01-01

Logs preserved from the final validation pass. Each file is the unmodified output of the command named here; the exit code is the
last line of the file where the command wrote one.

| File | Command (working directory: repository root unless stated) | Exit / result |
|---|---|---|
| final-core-default.log | `cargo test --no-fail-fast` in `rust/` (Core f7aa0f71 tree) | exit 0; 901 passed, 0 failed, 86 ignored |
| final-core-pg.log | `cargo test --no-fail-fast -- --ignored` in `rust/`, AIGOV_DB_DURABILITY=single_node, AIGOV_TEST_PG_ADMIN_URL set | exit 101 in the first run: 90 passed, 3 failed for missing inputs (DATABASE_URL, AIGOV_LEDGER_BENCHMARK_OUT, volume variables). Each input was then supplied; see the next rows |
| core-enterprise.log | `cargo test --test enterprise_api_http -- --ignored` with DATABASE_URL set | exit 0; 1 passed |
| core-benchmark.log | `cargo test --test long_ledger_benchmark -- --ignored` with AIGOV_LEDGER_BENCHMARK_OUT set | exit 0; 1 passed |
| two-volume-final.log | `bash scripts/two_volume_rollback.sh` | exit 0; "two-volume-rollback: OK" |
| signing-unavailable.log | engine test `signing_unavailable_http` against the fault-injection Core build | exit 0; 1 passed |
| final-py-full6.log | `python -m pytest python/tests -q -rs` at 5124d5cd with every local prerequisite set | exit 0; 2098 passed, 0 failed, 95 skipped, 2 xfailed |
| pg-env-run2.log | PostgreSQL-gated Python files with disposable test-named databases | exit 0; 77 passed, 43 skipped (before the last staging fix) |
| misc-pg.log | migration, rollback, tenant and policy-revision files | 3 passed, 12 skipped (before the migration fix) |
| interop-run.log | interoperability, hybrid export, OpenTelemetry and smolagents adapter tests with local binaries | exit 0; 94 passed |
| dpv-run.log | DPV failover and durability files with local PostgreSQL 16 bins | exit 0; 4 passed, 13 skipped (Phase 4 markers) |
| container-run.log | container runtime tests with the locally built `aigov-core:test` image | exit 0; 16 passed |
| e2e-final.log | trusted lifecycle against a real Core on PostgreSQL | exit 0; 7 passed |
| qs-final.log | `examples/model-promotion-quickstart/quickstart.sh` from a fresh venv | exit 0; 4/4 checks |
| ce-rust-v4.log | Compliance Engine `cargo test --no-fail-fast` in mandatory integration mode, at engine 6d8eaaea and Core test tooling f7aa0f71 | exit 101; 715 passed, 11 failed (10 blocked: see the closure report; 1 passes against the fault-injection build, see signing-unavailable.log), 7 ignored |

## Final pass (Core 9d7e0ada, engine ac789d29, Python at 9d7e0ada)

| File | Command | Exit / result |
|---|---|---|
| core-default-9d7e0ada.log | `cargo test --no-fail-fast` in `rust/` | exit 0; 878 passed, 0 failed, 86 ignored |
| core-pg-9d7e0ada-first-run.log | `cargo test --no-fail-fast -- --ignored` | exit 101; 90 passed, 3 failed for missing inputs, then run with inputs (next rows) |
| core-enterprise-final.log | `cargo test --test enterprise_api_http -- --ignored` with DATABASE_URL | exit 0 |
| core-benchmark-final.log | `cargo test --test long_ledger_benchmark -- --ignored` with AIGOV_LEDGER_BENCHMARK_OUT | exit 0 |
| two-volume-final-9d7e0ada.log | `bash scripts/two_volume_rollback.sh` | exit 0 |
| final-py-9d7e0ada.log | `python -m pytest python/tests -q -rs` with every local prerequisite | exit 0; 2098 passed, 0 failed, 95 skipped, 2 xfailed |
| quickstart-final.log | `examples/model-promotion-quickstart/quickstart.sh` | exit 0; 4/4 |
| ce-regression-final.log | engine `cargo test --no-fail-fast`, `AIGOV_REQUIRE_INTEGRATION=1`, release Core 9d7e0ada | exit 101; 725 passed, 1 failed (the fault-injection test, below), 7 ignored |
| ce-signing-fault-final.log | engine `signing_unavailable_http` with the fault-injection Core 9d7e0ada | exit 0; 1 passed |
| ce-ignored-nonstripe.log | the three non-Stripe ignored engine tests: `bench_state_reconstruction` (library binary), `since_performance_small_and_large_traces` (`ai_decision_events_since_http`), `concurrent_first_requests_create_a_single_team` (`tenant_provisioning_audit_http`) | each passes with its own binary; the four Stripe test-mode tests (`stripe_real_test_mode`) need STRIPE_TEST_SECRET_KEY and were not run |


## Subsequent evidence at 7addbb67 and the candidate pin

| File | Recorded result |
|---|---|
| [final-py-7addbb67.log](final-py-7addbb67.log) | exit 0; 2100 passed, 95 skipped; 61 warnings. Supersedes the previous 2098 + 2 strict xfails count. |
| [clean-build-e449e1c7.log](clean-build-e449e1c7.log) | locked release build exit 0; binary SHA-256 `b9cdb9532c8eb370390d35d9b8a38cc33bb8159c7d56bb5b81e167fb368ed9b2`. |
| [policy-revision-final.log](policy-revision-final.log) | 1 passed; does not by itself establish the policy-revision-binding gap as closed. |

Remote readback confirms identical Rust subtrees for the CE candidate pin `e449e1c7` and Core review head `8bd422a2`; no new runtime tests were run in the documentation consolidation. The [scope amendment](../stripe-scope-amendment.md) governs the four unexecuted Stripe tests; [contract reconciliation](../approval-authority-http-contract-reconciliation.md) and [Phase 4 record](../phase4-execution-record.md) identify remaining obligations.
