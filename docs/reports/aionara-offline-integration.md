# Audit report: AIONARA-shaped offline authorization fixture (PR #728)

The change adds an offline-only synthetic task.submit example and a dedicated
pull-request job that builds the existing Rust Core and runs against a disposable
PostgreSQL 16 service. The job uses read-only repository permissions and pinned
checkout and Python setup actions. No existing Core runtime, ledger, policy,
signature verification, or compliance logic is changed.

## Evaluation gate

Verified in [AIONARA offline integration run 52257248962](https://github.com/AIGovDev/aigov-core/actions/runs/52257248962)
at head `189b5530874df12a16fb2c1665e26568f960c0db` on 2026-12-28:

- `cargo build --manifest-path rust/Cargo.toml --release --locked --bin aigov_audit`: passed.
- `python examples/integrations/aionara/test_offline.py`: passed.
- `python examples/integrations/aionara/test_adapter.py`: two tests passed.
- `python examples/integrations/aionara/run_core.py --binary rust/target/release/aigov_audit --database-url "$DISPOSABLE_LOCAL_POSTGRES_URL"`:
  returned Core ALLOW, dispatch true, local Core receipt recorded, one callback,
  Core DENY for the unapproved operation, and passing Core evidence verification.
  Synthetic worker status was TASK_STATE_INPUT_REQUIRED with no AIONARA receipt.

The altered-argument replay did not produce another callback. The simulated
receipt digest is a fixture check, not an actual AIONARA receipt.
The example does not validate any live AIONARA service, real worker identity,
external completion, or independent adoption. The prior A2A reference covers a
different boundary. No production credentials, task IDs, customer data or
payment path is exercised.

The [compliance run 52257248621](https://github.com/AIGovDev/aigov-core/actions/runs/52257248621)
at that head failed the audit-report requirement because a workflow was added
without a changed report. This report supplies the missing change-specific
evidence and leaves all compliance and branch protection rules unchanged.
Downstream compliance checks must be verified on the new revision.

## Human approval gate

Maintainer review and successful required checks remain necessary before
merging to staging. This report is not an approval, a claim of overall CI
success, a live deployment, or a claim of interoperability acceptance.
