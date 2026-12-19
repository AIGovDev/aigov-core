# Unsigned-policy override refused in staging (2026-12-19)

## Scope

Phase 2 priority: removal or strict development-only isolation of unsigned-policy overrides.

- `AIGOV_ALLOW_UNSIGNED_POLICY_FILE=1` is refused in staging and production in every case. Staging previously accepted an unsigned policy file when no signed bundle was configured. A Dev environment still reads an unsigned file.
- Staging and production now require a signed policy bundle and its PostgreSQL policy-revision anchor. Staging deployments without them refuse to start.
- `python/tests/test_security_isolation.py` and `python/tests/test_staging_e2e.py` start staging from a signed bundle and require `AIGOV_DATABASE_URL`. Without a database they skip with that reason. Their PostgreSQL-backed runs are the deployment-readiness evidence, not local skips.
- Docs: policy-signing and staging-policy-verification state that the override is refused in staging, with no opt-in.

## Evaluation gate

Status: pass for the local checks listed below. Repository CI on the pull-request head is the authority for merge.

- `cargo test --locked`: 597 passed, 47 ignored (PostgreSQL-gated, as on staging).
- `cargo clippy --locked --lib -- -D warnings`: pass. `cargo fmt --all --check`: pass.
- Unsigned-policy Rust tests (`policy_unsigned_optin`, `policy_unsigned_file`, `tb_staging_unsigned_override_refused`, `tb_unsigned_optin_prod_refused`, `tb_dev_unsigned_file_ok`): 17 passed.
- The two staging fixtures are not run locally here. They run in CI against a PostgreSQL service.

## Human approval gate

Status: approved by the maintainer for the staging requirements (signed bundle and PostgreSQL anchor), 2026-12-19. Deployment verification is required before any staging deploy.

Reviewer: pending.
