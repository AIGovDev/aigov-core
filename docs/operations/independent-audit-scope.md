# Independent security audit: scope, claims, and closure criteria

Status: **BLOCKED**. No auditor has been contacted, engaged, or paid, and no scope has been agreed. Internal scans
(`cargo-audit`, `pip-audit`, `secret-scan`, `dependency-scan`, `security-scan`) and the team's own reviews are not an
independent audit and must not be reported as one.

## What an auditor needs to start

1. A named external auditor and a signed statement of work (not requested by this document).
2. The commit to audit (the release candidate SHA) and a read-only repository copy at that SHA.
3. The reproduction commands in section 4, run on a clean host.
4. Written permission to run the fault-injection and fencing tests in an isolated environment.

## Scope

In scope: the PostgreSQL-backed authorization path (`rust/src/pg_ledger.rs`, its migrations), fencing authority
(`python/aigov_py/fencing_authority.py`, `scripts/fencing/`), trust-root and key-registry verification
(`python/aigov_py/trusted/`), the Core HTTP surface that issues authorizations, release provenance
(`scripts/release/`), and the staging deployment configuration (`docs/operations/remote-staging-runbook.md`).

Out of scope: the marketing site, the Hugging Face demo Space, third-party provider integrations, and
production infrastructure that this repository does not control.

## Assets

- A1 Authorization records: the signed execution authorizations issued by Core.
- A2 The shared ledger: append-only evidence events and their hash chain, in PostgreSQL.
- A3 Approvals: human approval events that gate consequential calls (single use).
- A4 Signing keys: the Core execution-authorization key and the trust roots of other organizations.
- A5 Fencing epoch: the value that decides which host may authorize.
- A6 Release artefacts and the staging deployment identity (commit SHA and image digest).

## Threat model (summarised)

| Threat | Actors | Relevant claims |
|--------|--------|-----------------|
| Reuse of one approval for several calls, including across hosts, retries, or concurrent requests | An agent or a host operator | S1 |
| A host or network partition that lets a stale host keep authorizing | A failed or partitioned host | S4 |
| Rewriting or truncating committed events; replaying an old log head | A database or storage operator, a network attacker | S5, S6 |
| A forged or substituted trust root, or a root accepted without out-of-band pinning | A network attacker, a malicious partner | S6 |
| Disclosing an authorization that is not yet durable (lost on failover) | A crash or failover | S2, S3 |
| Leaking a signing key through the image, the environment, or the repository | Insider, supply chain | S7 |
| Deploying a commit other than the reviewed one | Release process | S9 |

Out of the threat model for this audit: physical access to the managed database provider, denial of service at the
network edge, and the correctness of external model outputs.

## Security claims under audit

Each claim is listed with the evidence that exists today. Existing evidence is an input to the audit, not a finding.

| ID | Claim | Existing evidence (not a proof) |
|----|-------|------|
| S1 | An approval authorizes at most one consequential call per tenant, across hosts sharing one database | `rust/tests/pg_ledger_pg.rs` (single-use, race, retry); `python/tests/test_pg_multihost_http.py`; `formal/PgAuthorizationTransaction.tla` (bounded) |
| S2 | A refused or failed authorization leaves no committed record | `rust/tests/pg_ledger_pg.rs` (`an_uncommitted_transaction_leaves_nothing_behind`, signing refusal); crash tests in `python/tests/test_crash_consistency_core.py` |
| S3 | An authorization is not disclosed before its commit is durable on a synchronous standby | Implemented (`confirm_standby_flush`); **not verified** in CI because it needs a standby (see gate 1) |
| S4 | A stale or partitioned leader cannot authorize after a newer epoch | `python/tests/test_fencing_etcd_dpv.py`, `test_fencing_core_dpv.py`; etcd 3.4.30 pinned |
| S5 | Committed ledger records are append-only and the chain is tamper-evident | Triggers and chain checks in `rust/migrations/0005_pg_ledger.sql`; `scripts/check_pg_schema_invariants.py` |
| S6 | Trust roots are pinned out of band; rotation, revocation, and rollback are refused | `python/tests/test_trust_root_*`, `test_cross_organization_key_trust.py` (two organizations in one process; **not** an external exchange) |
| S7 | No signing key is present in the image, the service environment, or the repository | Runbook threat model (`remote-staging-runbook.md`, section 3); not independently tested |
| S8 | The Kubernetes deployment runs one replica until S3 and gate 1 are verified | `deployments/helm/` values and the Recreate strategy; the one-replica rule is documented, not enforced by a cluster policy |
| S9 | Release artefacts match the reviewed commit | `python/tests/test_release_provenance_verifier_dpv.py`; checksums after SBOMs |

## Reproduction

```sh
# Formal model and refinement map (bounded; not a proof of the implementation)
python3 scripts/check_pg_refinement_map.py
java -cp <tla2tools-1.7.4.jar> tlc2.TLC -workers 2 -deadlock -config formal/PgAuthorizationTransaction.cfg formal/PgAuthorizationTransaction.tla

# PostgreSQL behaviour (disposable server; name of the database must contain "test")
AIGOV_TEST_PG_ADMIN_URL=postgresql://... AIGOV_TEST_OWNER_ID=auditor1 AIGOV_DB_DURABILITY=single_node \
  cargo test --locked --test pg_ledger_pg -- --ignored        # run in rust/
AIGOV_TEST_PG_ADMIN_URL=postgresql://... python3 scripts/check_pg_schema_invariants.py

# Fencing (three local etcd members; needs etcd 3.4.30)
cd python && AIGOV_TEST_PG_ADMIN_URL=... ETCD_BIN=... FENCING_DIR=... python3 -m pytest tests/test_fencing_etcd_dpv.py -q
```

## Closure criteria

- Every finding is recorded with severity, reproduction steps, and the affected claim ID.
- Critical and High findings are fixed and re-tested by the auditor, or accepted by the named owner in writing with a date.
- The auditor's report is published or filed unchanged, with its scope and commit SHA.
- Gate 4 closes only when the report's commit SHA equals the deployed revision (see the staging provenance procedure).

Until these criteria are met, the gate is BLOCKED.
