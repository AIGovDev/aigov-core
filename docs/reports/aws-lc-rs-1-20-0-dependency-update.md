# AWS-LC Rust dependency update audit

## Scope

Updates the Rust `aws-lc-rs` pin from 1.19.0 to 1.20.0 and synchronizes the workspace and downstream consumer lockfiles. No application source or cryptographic configuration is changed by the update.

## Evaluation gate

Reviewed the three changed dependency files and checked that both lockfiles resolve the same `aws-lc-rs` 1.20.0 and `aws-lc-sys` 0.48.0 entries. On original PR head `404be0f`, 13 of 14 workflows passed; [compliance](https://github.com/AIGovDev/aigov-core/actions/runs/50526486198) did not pass because a report was absent. The updated head must pass CI; results from the original head do not apply to the updated head.

## Human approval gate

Pending maintainer review. Confirm the scope, lockfile consistency, and current CI before approving. No release or production change is authorized by this report.
