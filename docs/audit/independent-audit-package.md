# Independent security audit package (G15)

Status: **package prepared; audit not commissioned; no auditor engaged.** Everything in this document is internal. Internal reviews, scans and CI results are not an independent audit and must not be presented as one. G15 stays **Blocked** until an external auditor is engaged and reports.

Scope source of truth: `docs/operations/independent-audit-scope.md` (assets, scope, out-of-scope). This document adds the threat model, architecture, reproduction commands, known limitations and acceptance criteria that an auditor needs.

## 1. Commit to audit

- Candidate: the release candidate SHA, to be chosen by the owner. At preparation time the code head is `c89f777`; the branch head carries documentation after it. The audit must name one commit, and the reproduction below must run at that commit.
- The repository is `AIGovDev/aigov-core`; PR #553 (`feat/multi-host-core-integration`) carries the multi-host work. PR #537 is out of scope for this package.

## 2. Architecture (as implemented)

| Component | Where | Role |
|---|---|---|
| Core HTTP service | `rust/src/aigov_api.rs`, binary `aigov_audit` | Issues authorizations, serves protected reads, enforces roles, tenants and approvals |
| PostgreSQL ledger | `rust/src/pg_ledger.rs`, migrations in `rust/migrations/` | Authoritative store; migrations embedded in the binary; `AIGOV_AUTO_MIGRATE` for ephemeral databases only |
| Fencing authority | `python/aigov_py/fencing_authority.py`, `rust/src/fencing.rs`, `scripts/fencing/` | Three-member etcd quorum; a fence record and a lease-backed promotion gate; executor refuses a stale epoch |
| Failover | `python/aigov_py/failover.py` | Fence the former primary, record the fence, promote, rejoin as standby |
| Trust root and key registry | `python/aigov_py/trusted/`, `rust/src/key_registry.rs` | Root-signed trust file; trust anchoring; rollback and substitution refused |
| OIDC | `rust/src/oidc.rs` | Issuer, audience, expiry and JWKS rotation checks; single-use authorization across cores |
| Executor reference | `python/aigov_py/fenced_target.py` | Reference executor; strict mode refuses targets that cannot enforce the epoch atomically |
| Release and provenance | `scripts/release/`, `.github/workflows/release-provenance.yml` (prepared, not run) | Digests, SBOM, source revision, keyless attestation (design) |
| Formal models | `formal/*.tla`, `docs/architecture/formal-correspondence.md` | Bounded model checking and sampled traces; not a refinement proof |

Trust boundaries: client to Core (HTTP, authenticated by API key or OIDC token); Core to PostgreSQL (single database shared by tenants); Core and executor to etcd (quorum); operator to staging (out of this repository's control).

## 3. Threat model (summary)

Adversary classes considered in the internal reviews (`docs/audit/adversarial-review-2026-11-30.md`, `docs/audit/adversarial-review-2026-12-01.md`):

1. **Unauthenticated or wrong-tenant caller**: refused on every protected read and write; cross-tenant event ids tested.
2. **Replayed or double-used approval**: single use across two processes; binding of the arguments hash.
3. **Stale authority after failover** (split brain): fencing epoch and lease; executor refuses a stale epoch; promotion gate needs every other primary recorded as fenced.
4. **Rolled-back or substituted trust file / policy**: anchored trust file; rollback and substitution refused; digest bound in the anchor.
5. **Crash during a consequential step**: fault points before and after the anchor; recovery tests.
6. **Tampered release artifact**: checksum and provenance verification (offline checks exist; keyless attestation not yet run for a release).

Residual assumptions (documented, not proven): A-FENCER (the executor enforces the epoch atomically in its target write), A-TOPOLOGY (etcd members are on independent failure domains), A-GATE (the promotion gate is held only by its lease holder). Decision R-2 (reference executor) is recorded in the adversarial review.

## 4. Reproduction (run at the audit commit, on a clean host)

```text
# Rust: full suite (PostgreSQL 16 service with postgres/postgres, DATABASE_URL, AIGOV_AUTO_MIGRATE=true, AIGOV_PG_TEST_DESTRUCTIVE=1)
cd rust && cargo test --all --locked -- --test-threads=1

# Python: full suite (etcd 3.4.30 on PATH or ETCD_BIN; DPV_PG_BIN to PostgreSQL 16 binaries; AIGOV_TEST_PG_ADMIN_URL; release binaries)
cd python && python -m venv .venv && . .venv/bin/activate && pip install -e ".[dev]" 'psycopg[binary]>=3.3.9' PyNaCl requests cryptography pytest-timeout smolagents==1.26.0
python -m pytest -q

# Formal: bounded model checking, configurations in formal/
# TLC model checks and refinement-map tests: the steps of .github/workflows/formal-invariants.yml
#   (tla2tools.jar pinned by SHA-256; scripts/check_pg_refinement_map.py; mutation tests)

# Release artifacts: reproducibility across two runners (container build)
# .github/workflows/reproducibility-ci.yml (compares image digests and binaries)
```

Expected results at code head `c89f777` (CI): Rust suite passes; Python full suite on a fresh Ubuntu VM is recorded in `docs/operations/enterprise-readiness-2026-12-03.md` (T12); stress job 24 of 24 on 18 consecutive runs; multi-host PostgreSQL 234 passed; reproducibility: identical digests on two runners.

## 5. Known limitations (stated, not hidden)

- No independent audit has been performed. All evidence is internal.
- Three-member etcd on one host in CI; separate hosts are not tested (T13 blocked).
- Bounded model checking and sampled traces; no refinement proof between the Rust code and TLA+.
- Keyless signing is verified only for disposable CI artifacts; no production signing key exists (L09 blocked).
- Staging deployment provenance is unverified: the deployed revision and image digest cannot be tied to a commit (T14).
- The WAL `no space left on device` source (an observed stress-run error, not reproduced in the final runs) is undetermined.
- An invocation's member logs from one earlier stress failure (run 46886481260) were not captured.
- Docker Desktop on the development host has an I/O fault (T09); container tests run in CI, not locally.
- The reference executor is not a production target adapter; arbitrary third-party APIs are not fenced.

## 6. Acceptance criteria for the audit (proposed; the owner agrees them with the auditor)

1. The auditor reports against one named commit; findings reference file and line at that commit.
2. Every finding is classified (critical, high, medium, low, informational) and either fixed on a new commit with a regression test, or accepted in writing by the owner.
3. No finding of class critical or high remains open at release.
4. The auditor reproduces the Rust and Python suites from section 4 and states what they could not reproduce.
5. The auditor tests the fencing, failover and approval paths with adversarial inputs beyond the included tests (the existing negative controls are the starting point, not the limit).
6. The report is delivered in writing and is accepted by the owner before G15 is marked complete.

## 7. What an auditor needs from the owner

- A signed statement of work and a named auditor (not requested here).
- Read-only repository access at the audit commit.
- Permission to run fault-injection and fencing tests on isolated hosts, and a budget for them (see the enterprise readiness report, section "Blocked items").
- Permission to use a test PostgreSQL and etcd on the auditor's side; no production credentials.

## 8. What this package does not claim

It does not claim that the code is secure, correct or ready for production. It claims only that the scope, the architecture, the threat model, the reproduction commands and the limitations above are written down and that the reproduction commands were run in CI on the head named in section 1.

## 9. Final owner package for engagement (2026-12-05)

Use this section to start an engagement. Nothing here has been sent to an auditor.

Provide to the auditor, at one exact commit (the one named in the statement of work, not a branch):
- the repository at that commit, with its `Cargo.lock` and `python/` lock state;
- the reproduction steps of §4, and the CI run IDs of that commit;
- `docs/audit/adversarial-review-2026-11-30.md` and `docs/audit/adversarial-review-2026-12-01.md` (the internal review, labelled as internal);
- the known limitations of §5, unchanged.

Acceptance criteria, which the owner and the auditor must agree in writing before work starts:
1. The report names the commit audited and every finding with severity, reproduction and status.
2. Each critical or high finding is either fixed on a later commit that the auditor retests, or accepted by the owner in writing.
3. The auditor states the scope covered and the scope excluded (in particular: the Python reference executor, the external hosts, the production signing).
4. The report is delivered in writing, signed by the auditor, and stored with the commit reference in `docs/audit/`.

Owner decisions required before engagement: auditor choice, budget, the commit to audit, and whether the auditor may test against a private
deployment. Cost: not quoted.

Security: share the repository through read access only; no production credentials, no staging secrets, no signing keys.
Rollback: the engagement can be stopped at any time; no system state changes.
