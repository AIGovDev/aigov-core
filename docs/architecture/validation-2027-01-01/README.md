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
