# Staging requires a verified signed policy bundle; the legacy policy never decides outside Dev (2026-12-21)

## Scope

Phase 2 runtime enforcement. Three changes in `rust/src/aigov_api.rs` and `rust/src/policy_store.rs`:

1. **Staging requires a signed bundle.** Startup previously allowed staging to run on the default or legacy policy when no bundle was configured. Staging now refuses to start without `AIGOV_POLICY_BUNDLE_FILE` or a `policy.bundle.<env>.json` / `policy.bundle.json` in `AIGOV_POLICY_DIR`. Production already had this rule.
2. **No legacy fallback outside Dev.** `resolve_for_request` fell back to the legacy file-based policy when no bundle was loaded. Outside Dev, decisions now go through `resolve_for_request_checked`, which returns `policy_not_covered` unless a verified bundle governs the tenant. An ingest for an uncovered tenant is refused; the approval gate is required by default.
3. **Tenant binding from the signed bundle.** A bundle governs only the tenants named in its signed `selectors.tenants` (`*` covers all). The field was previously unused. Existing fixtures use `*`.

A startup with no verified bundle refuses with "no verified signed policy bundle was loaded" if the bundle set is empty outside Dev.

Behaviour change, intended: a staging deployment without a signed bundle, or with a bundle that does not name its tenant, refuses. Deployment prerequisites are in the operator checklist below.

## Tests

- `rust/tests/policy_staging_requires_bundle.rs`: staging without a bundle refuses to start.
- `rust/src/policy_store.rs` unit tests: a signed bundle governs only its selectors' tenants; the legacy fallback never governs outside Dev; the unknown-event rule applies when a bundle covers the tenant.
- The unsigned-override tests (`policy_unsigned_optin`, `policy_unsigned_file`, `tb_staging_unsigned_override_refused`, `tb_unsigned_optin_prod_refused`, `tb_dev_unsigned_file_ok`) pass; their assertions match the refusal wording, which names the signed bundle requirement.
- Python staging integration tests need a signed bundle and PostgreSQL. They run in CI with the PostgreSQL service and skip locally without `AIGOV_DATABASE_URL`.

## Evaluation gate

Status: pass for the local checks below. Repository CI on the merge-group commit is the authority for merge.

- `cargo test --locked`: 600 passed, 0 failed, 47 ignored (PostgreSQL-gated, as before).
- `cargo clippy --locked --lib -- -D warnings`: pass. `cargo fmt --all --check`: pass.

## Operator checklist before a staging deploy

- Confirm the live staging service has `AIGOV_POLICY_BUNDLE_FILE` (or a `policy.bundle.staging.json` in `AIGOV_POLICY_DIR`) and that the bundle's signed `selectors.tenants` covers the staging tenants.
- Confirm `DATABASE_URL` points at the staging PostgreSQL (private networking) for the policy-revision anchor.
- Confirm the trust store (`AIGOV_POLICY_TRUST_ED25519_JSON`) contains only public keys.
- This repository cannot inspect the live Railway service. These checks are the operator's.

## Human approval gate

Status: approved by the maintainer for the signed-bundle and PostgreSQL anchoring requirements, 2026-12-19.

Reviewer: pending.
