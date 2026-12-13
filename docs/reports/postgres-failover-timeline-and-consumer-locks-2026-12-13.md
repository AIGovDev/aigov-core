# PostgreSQL failover timeline test and consumer lockfiles — 2026-12-13

## Summary

This change addresses the intermittent PostgreSQL timeline assertion recorded in run `48794890057` and refreshes the lockfiles for the minimal-project and immutable-S3 path consumers after `aigov_audit` advanced to `0.4.0-rc.1`.

## Changes

- `python/tests/test_failover_procedure_dpv.py` now forces a synchronous checkpoint on the promoted standby before reading `pg_control_checkpoint()`. Promotion can leave the control-file checkpoint on the former timeline briefly after recovery ends; reading it immediately can therefore observe the old timeline. The test compares the promoted timeline against the saved former-primary timeline.
- `examples/minimal-project/Cargo.lock` and `rust/adapters/immutable_s3/Cargo.lock` were regenerated with `cargo update -p aigov_audit` against the current path dependency.
- No production failover code, dependency manifest, branch protection, deployment setting, or infrastructure was changed.

## Local validation

- `cargo metadata --locked --format-version 1 --manifest-path examples/minimal-project/Cargo.toml` — passed.
- `cargo check --locked --manifest-path examples/minimal-project/Cargo.toml` — passed.
- `cargo metadata --locked --format-version 1 --manifest-path rust/adapters/immutable_s3/Cargo.toml` — passed.
- `cargo check --locked --manifest-path rust/adapters/immutable_s3/Cargo.toml` — passed.
- `python3 -m py_compile python/tests/test_failover_procedure_dpv.py` — passed.
- `git diff --check` — passed.
- The PostgreSQL failover test was not run locally because PostgreSQL 16 server binaries are unavailable in this environment. The `Multi-host PostgreSQL authorization` CI job must pass on this PR head before the fix is considered validated.

## Evaluation gate

This correction is accepted when the failover test passes in CI on the exact PR head, both Cargo consumers pass their locked metadata and build checks, and all required branch-protection contexts are successful.

## Human approval gate

This change is proposed through a PR into protected `staging`. It does not merge or deploy. After maintainer merge, staging-to-main PR #579 will include the correction through its updated head.
