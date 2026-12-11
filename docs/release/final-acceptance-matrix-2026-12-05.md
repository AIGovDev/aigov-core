# Final acceptance matrix, production-readiness checklist (2026-12-05)

Source: the 81 rows of `docs/release/production-readiness-checklist.md`. Each row keeps its ID. The category below is what the
evidence supports today; it is not a claim of completion for any row marked as not verified.

**Result: 4 of 81 rows complete (L01, L02, L05, L08). 68 are verified internally; 9 are not complete. The target 81/81 is NOT met.** Categories follow the status column of `production-readiness-checklist.md`, which is the canonical source.

| Category | Count | IDs |
|---|---|---|
| Verified (internal) | 68 | all rows not listed below |
| Complete | 4 | L01, L02, L05, L08 |
| Blocked: external resource | 4 | G15, T12, T13, T14 |
| Blocked: owner approval | 1 | T09 |
| Blocked: owner decision | 1 | L09 |
| Incomplete | 1 | L06 |
| Not started (owner decision or authorization) | 2 | L07, L10 |
| **Total** | **81** | open: 9 |

Verified (internal) means: the implementation, its tests and its CI evidence are recorded in the checklist row, with the commit.
It does not mean an independent audit, an independent machine or a live deployment.

| ID | Requirement | Category | Owner action or note |
|---|---|---|---|
| D01 | PostgreSQL ledger | Verified (internal) | None. |
| D02 | HTTP authorization lifecycle | Verified (internal) | None. |
| D03 | Independent Core processes | Verified (internal) | None. |
| D04 | Atomic approval consumption | Verified (internal) | None. |
| D05 | Idempotent retries | Verified (internal) | None. |
| D06 | Authoritative database time | Verified (internal) | None. |
| D07 | Tenant-scoped event IDs | Verified (internal) | None. |
| D08 | Filesystem-to-PostgreSQL migration | Verified (internal) | None. |
| D09 | Unsafe rollback prevention | Verified (internal) | None. |
| D10 | Backup and restore | Verified (internal) | None. |
| H01 | Pre-commit durability guard | Verified (internal) | None. |
| H02 | Unsupported asynchronous HA rejection | Verified (internal) | None. |
| H03 | Post-commit replication acknowledgement barrier | Verified (internal) | None. |
| H04 | Protection against synchronous configuration changes | Verified (internal) | None. |
| H05 | Durability across retries and recovery | Verified (internal) | None. |
| H06 | Safe promotion candidate selection | Verified (internal) | None. |
| H07 | Preservation of acknowledged transactions during failover | Verified (internal) | None. |
| F01 | Three-member etcd quorum | Verified (internal) | None. |
| F02 | Quorum-backed leadership | Verified (internal) | None. |
| F03 | Monotonic fencing epochs | Verified (internal) | None. |
| F04 | Stale-primary authorization rejection | Verified (internal) | None. |
| F05 | Independent executor authority verification | Verified (internal) | None. |
| F06 | Quorum-loss fail-closed behavior | Verified (internal) | None. |
| F07 | End-to-end replay protection | Verified (internal) | None. |
| F08 | Automated safe failover | Verified (internal) | None. |
| F09 | Safe former-primary rejoin | Verified (internal) | None. |
| F10 | End-to-end asymmetric partition testing | Verified (internal) | None. |
| F11 | Infrastructure fencing / STONITH | Verified (internal) | None. |
| G01 | Ed25519 signed policy bundles | Verified (internal) | None. |
| G02 | Policy anti-rollback | Verified (internal) | None. |
| G03 | Independent trust root | Verified (internal) | None. |
| G04 | Key rotation and revocation | Verified (internal) | None. |
| G05 | OIDC authentication | Verified (internal) | None. |
| G06 | Role-based authorization | Verified (internal) | None. |
| G07 | Human approval enforcement | Verified (internal) | None. |
| G08 | Trusted Execution SDK | Verified (internal) | None. |
| G09 | Executor crash recovery | Verified (internal) | None. |
| G10 | Policy activation crash testing | Verified (internal) | None. |
| G11 | Release binary fault-injection exclusion | Verified (internal) | None. |
| G12 | Tenant isolation | Verified (internal) | None. |
| G13 | Final adversarial security review | Verified (internal) | None. |
| G14 | Approval revocation and exact action binding | Verified (internal) | None. |
| G15 | Independent external security audit | Blocked: external resource | Owner: choose an independent auditor and sign a statement of work for `docs/audit/independent-audit-package.md` §6. Cost not quoted. |
| G16 | Atomic target-side fencing and TOCTOU protection for supported targets | Verified (internal) | None. |
| T01 | Rust regression suite | Verified (internal) | None. |
| T02 | Python regression suite | Verified (internal) | None. |
| T03 | Test database isolation | Verified (internal) | None. |
| T04 | Concurrent database cleanup isolation | Verified (internal) | None. |
| T05 | Branding CI check | Verified (internal) | None. |
| T06 | Local staging simulation | Verified (internal) | None. |
| T07 | Customer pilot tests | Verified (internal) | None. |
| T08 | Helm installation validation | Verified (internal) | None. |
| T09 | Docker I/O recovery | Blocked: owner approval | Owner: approve steps 1 to 6 of `docs/operations/docker-io-recovery-2026-12-03.md` (needs about 20 GB free; 8.2 GiB free now). |
| T10 | Remaining container-backed Python tests | Verified (internal) | None. |
| T11 | Resolution of critical strict xfails | Verified (internal) | None. |
| T12 | Independent Linux VM validation | Blocked: external resource | Owner: provide a provisioned, non-GitHub-hosted Linux VM (spec §1) and approve an ephemeral runner. |
| T13 | Multi-machine validation | Blocked: external resource (implementation complete; live run not executed) | Four scenarios (stale-primary, automated failover, infrastructure fencing, former-primary rejoin) plus partition recovery, preservation and replay are implemented in `python/tests/test_external_host_faults.py` with remote adapters in `scripts/infra/external/remote_pg.py`. Local contract tests (40) and harness unit tests run in CI on `45e664e` (code identical at `13c8a34`): `aigov-ci` success on `13c8a34`, run 47620080786, step 'External fault harness unit tests' success. Not live-verified: no separate PostgreSQL hosts exist. Owner: provide two Core hosts, one managed PostgreSQL (private, TLS), the `AIGOV_TEST_EXTERNAL_*` variables and `aigov-test-postgres.service` units, then run `python3 scripts/infra/external/run_external_validation.py`. |
| T14 | Live staging revision validation | Blocked: external resource | Owner: state the source commit of deployment 02ebb75b, or authorize a redeploy from a recorded commit. |
| T15 | Final exact-HEAD CI | Verified (internal) | None. |
| T16 | Concurrent etcd test isolation | Verified (internal) | None. |
| R01 | Same-host Rust binary reproducibility | Verified (internal) | None. |
| R02 | Python wheel reproducibility | Verified (internal) | None. |
| R03 | Deterministic Python sdist | Verified (internal) | None. |
| R04 | SBOM | Verified (internal) | None. |
| R05 | TLA+ model checking | Verified (internal) | None. |
| R06 | Shared Rust/TLA+ scenarios | Verified (internal) | None. |
| R07 | Persistent raw benchmark evidence | Verified (internal) | None. |
| R08 | Container reproducibility | Verified (internal) | None. |
| R09 | Independent-machine reproducibility | Verified (internal) | None. |
| R10 | Formal implementation correspondence | Verified (internal) | None. |
| R11 | Signed release provenance | Verified (internal) | None. |
| L01 | Complete PR #553 | Complete | None. |
| L02 | Merge PR #553 into staging | Complete | None. |
| L03 | Update PR #537 | Verified (internal) | None. |
| L04 | Integrated validation of both PRs | Verified (internal) | None. |
| L05 | Merge PR #537 | Complete | None. Merge verified: ce93a5e85bbd7c68194110fe41cba33b2cd2e132. |
| L06 | Final enterprise acceptance | Incomplete | Owner: final acceptance decision after the blocked items close. |
| L07 | Owner-approved closure of issue #501 | Not started (owner decision) | Owner: decide closure of issue #501 after L06. Not closed here. |
| L08 | Release candidate 0.4.0-rc.1 | Complete (non-published candidate) | Frozen revision `606174f6788d4255131031e5b8623b18c7d90221`, keyless-signing-ci run `47556579894`: build, attest, verify successful, including source/signer binding and offline verification. Artifact `keyless-ci-candidate` ID 15947129785. No tag or production publication; subsequent PR #571 changes are not part of this verified candidate. |
| L09 | Signed release artifacts | Blocked: owner decision | Owner: choose keyless signing (merge `release-provenance.yml` to `main`) or a production key; then run the dispatch. Not published here. |
| L10 | Production deployment | Not started (owner authorization) | Owner: production deployment is not authorized. Requires G15, T12, T13, T14 and L09 closed. |

## Candidate record (L08, L09)

Candidate evidence: `keyless-signing-ci` run 47556579894 on `606174f6788d4255131031e5b8623b18c7d90221`, jobs build/attest/verify succeeded; artifact `keyless-ci-candidate` (ID 15947129785). The run's attestation and offline verification are successful; individual digests remain in the run artifact and must be read from there rather than invented here. L08 is complete for this candidate only. L09 requires the actual production signed release and remains blocked.

## What this matrix does not do

It does not close issue #501, tag or publish a release, deploy, change Railway, change rulesets, or merge anything.
