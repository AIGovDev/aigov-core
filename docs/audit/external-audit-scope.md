# External audit scope and evidence package (prepared, not commissioned)

This document prepares an external audit. It does not commission one, and no paid audit has been engaged (checklist item G15 stays
**Blocked** until the owner approves a provider).

## Scope

In scope:
1. Core authorization lifecycle: `rust/src/aigov_api.rs` (issuance, duplicate disclosure, status), `rust/src/execution_authorization.rs`
   (payload, signing), `rust/src/pg_ledger.rs` (append, durability guard, acknowledgement barrier).
2. Fencing: `rust/src/fencing.rs` (authority client), `python/aigov_py/fencing_authority.py` (executor acceptance rule).
3. Target boundary: `python/aigov_py/fenced_target.py` (reference target).
4. Failover and rejoin: `python/aigov_py/failover.py`, `python/aigov_py/infra_fencing.py`.
5. Release signing and provenance: `scripts/release/release_signing.py`, `scripts/sbom/`.

Out of scope for this package: the policy and key-registry internals beyond their use in issuance; the SDK surfaces that do not touch
authorization; the Helm and container configuration; the external executor, which is not part of this repository.

## Claims the audit is asked to test

- An authorization is never disclosed or accepted from an epoch that is not the current authority epoch (invariants I5, I6, I9).
- A stale primary cannot produce a write that a fenced target applies (I7, I8).
- A physically unconfirmed former primary is never promoted (infrastructure fencing).
- Acknowledged approval consumption survives promotion for eligible candidates (H07, with the scope note: not zero-data-loss HA).

## Evidence package

| Item | Location |
|---|---|
| Invariants and trust boundaries | `docs/architecture/fencing-invariants.md` |
| Adversarial review (internal) | `docs/audit/adversarial-review-2026-11-30.md` |
| Canonical checklist | `docs/release/production-readiness-checklist.md` |
| Formal models (TLC logs) | `docs/evidence/formal/2026-11-30/` |
| SBOMs | `docs/release/sbom/` |
| Consolidated report and history | `docs/reports/multi-host-core-integration-2026-11-29.md` |
| Raw negative controls | `docs/evidence/multi-host/validation-2026-11-29/negative-controls/` |
| Test suites | `python/tests/test_fencing_*`, `test_fenced_target_dpv.py`, `test_failover_*`, `test_infra_fencing_dpv.py`, `test_asymmetric_partition_dpv.py`, `test_pg_durability_dpv.py`, `rust/tests/` |

## Reproduction

- Rust suite: `cd rust && cargo test --locked`.
- Python suite: `cd python && python -m pytest tests -q` with `DPV_PG_BIN` (PostgreSQL 16 bin directory, with `pg_rewind`),
  `AIGOV_TEST_PG_ADMIN_URL` (a local admin URL), and `ETCD_BIN` / `ETCDCTL_BIN` (etcd 3.x).
- Formal models: `java -cp tla2tools.jar tlc2.TLC -config formal/FencedAuthority.cfg formal/FencedAuthority.tla` (tla2tools v1.7.4, SHA-256 in
  `docs/evidence/formal/2026-11-30/TOOL.txt`).
- SBOM: `python scripts/sbom/generate_sbom.py <dir> <python>` then `python scripts/sbom/validate_sbom.py <dir>`.

## Known limitations the auditor should expect

- Single-host validation. No independent-host or multi-machine evidence exists (T12, T13).
- The executor is a Python reference; no deployed executor is in scope.
- Infrastructure fencing is local-process only; no provider integration exists.
- No release artifact is signed with a production key. Signing tooling is tested with ephemeral keys only.
- The 2026-11-24 staging deployment has unverified provenance (see the checklist, T14).
