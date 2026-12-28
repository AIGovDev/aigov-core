# Audit report: native authorization quickstart

## Scope

This change adds a runnable synthetic ticket-authorization example, its validation notes, a README link, and quotes an existing PyYAML installation command in a workflow. It does not change the AIGov Core runtime, authorization policy, evidence schema, SDK, or production integrations.

The example exercises a pinned historical Core binary and SDK wheel against a disposable local PostgreSQL cluster. Its ticket performer and independent observer use a local SQLite database. It covers denial, approval with one state change, approval with no state change, and an unreachable Core endpoint.

## Risk and trust boundaries

- The quickstart is a deterministic integration demonstration, not a production security guarantee or a benchmark.
- The reviewer is a simulated fixture. Only the local executor path is governed.
- Authorization decisions, signed authorization, execution receipts, and independently observed state changes are reported separately.
- The artifact hashes are checked before execution. The pinned artifact is a historical CI build, not the current staging build.
- PostgreSQL and Core bind to dynamically selected loopback ports. The run uses fresh disposable data and does not accept an existing database URL.

## Evaluation gate

The PR author reports validation against Core commit `b5c898ec5218e21e39a0e42031c149a6f3a33e9d`:

- Four scenarios and 22 evidence checks passed.
- The pinned binary and wheel hashes were verified.
- Tampered wheel and optimized Python checks were rejected as expected.
- Bash syntax, Python compilation, formatting, and Ruff checks passed.
- Full repository CI is rerunning after this report was added.

## Human approval gate

No runtime authorization or evidence semantics are altered. Maintainer review is required before merge. The quickstart is a deterministic integration demonstration and does not claim production assurance.
