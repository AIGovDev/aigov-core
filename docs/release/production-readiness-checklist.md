# Production readiness checklist (canonical, 81 requirements)

Scope: PR #553 (`feat/multi-host-core-integration`) and its relation to PR #537. This checklist is the cumulative source of truth for the
81 stable requirement IDs below. IDs do not change. Scope changes are recorded in the section "Scope changes".

Status vocabulary, used exactly:
- **Implemented**: the code or document exists in the repository. Not tested end to end.
- **Locally verified**: a test that exercises the requirement ran on this host, against real processes where the requirement needs them.
- **Independently verified**: verified by a party other than the author, on infrastructure other than this host. **None is claimed.**
- **Blocked**: cannot be completed here, with the blocker named.
- **Incomplete**: not started, or started with a known gap.

"Verified commit" is the commit on which the cited test ran. "CI" means GitHub Actions on the PR head; it is hosted infrastructure and is
reported separately, not as independent verification. Local regression at code head `431ebf95` (full Rust and Python suites) and targeted
runs at `21a2c805` are the sources.

Current PR head at the time of writing: see "Exact HEAD" at the end.

## Distributed Core

| ID | Requirement | Status | Evidence path | Verified commit | Test coverage | Remaining limitations |
|---|---|---|---|---|---|---|
| D01 | PostgreSQL ledger | Locally verified | `rust/src/pg_ledger.rs`, `rust/migrations/0005_pg_ledger.sql` | 431ebf95 | `test_pg_multihost_http.py`, `test_pg_failure_matrix.py`, cargo `pg_ledger` tests | Tested on PostgreSQL 16 only |
| D02 | HTTP authorization lifecycle | Locally verified | `rust/src/aigov_api.rs` (`post_evidence`, `duplicate_response`) | 431ebf95 | `test_pg_multihost_http.py`, `test_governance_http.py` | Single tenant per process in several paths |
| D03 | Independent Core processes | Locally verified | `python/tests/test_pg_multihost_http.py` (separate processes, separate ledgers) | 431ebf95 | multi-host HTTP suite; container suite (blocked, T10) | Not on separate machines (see T13) |
| D04 | Atomic approval consumption | Locally verified | `pg_ledger.rs` (`approval_consumptions`, unique key) | 431ebf95 | `test_concurrent_consumption_across_hosts_authorizes_exactly_one` | Requires the durability guard (H01) for acknowledged consumption |
| D05 | Idempotent retries | Locally verified | `duplicate_response`; fenced target replay tests | 431ebf95 | `test_a_retry_of_an_authorized_call_returns_the_same_authorization_on_another_host`, `test_fenced_target_dpv.py` | Retry after an unknown outcome relies on the same request digest |
| D06 | Authoritative database time | Locally verified | `pg_ledger.rs` (`clock_timestamp()` after the head lock) | 431ebf95 | clock-skew tests in `test_pg_multihost_http.py` | Executor clocks are separate (see F05) |
| D07 | Tenant-scoped event IDs | Locally verified | migration `0009_tenant_scoped_event_ids.sql` | 431ebf95 | `test_event_id_cross_tenant_dpv.py` (4) | Migration 0007's global index is removed by 0009, not edited |
| D08 | Filesystem-to-PostgreSQL migration | Locally verified | `rust/src/ledger_migration.rs`, `migrate_ledger_to_postgres` | 431ebf95 | `test_pg_migration.py` | Not run against a production-size ledger |
| D09 | Unsafe rollback prevention | Locally verified | retirement in `pg_ledger.rs`; `test_pg_rollback.py` | 431ebf95 | `test_pg_rollback.py` | Rollback after database writes is refused, recovery is restore (see D10) |
| D10 | Backup and restore | Blocked | `python/tests/test_pg_restore.py`; restore procedure in `docs/operations/multi-host-migration.md` | — | `test_pg_restore.py`: **error, Docker storage fault (T09)** | Not verified in this pass. The earlier 'locally verified' status was wrong: the restore test has not passed since the Docker fault |

## Durability and HA

| ID | Requirement | Status | Evidence path | Verified commit | Test coverage | Remaining limitations |
|---|---|---|---|---|---|---|
| H01 | Pre-commit durability guard | Locally verified | `pg_ledger.rs` (`verify_durability`, `DURABILITY_UNVERIFIED`) | 431ebf95 | `test_pg_durability_dpv.py` (8) | The guard checks configuration; it cannot stop a commit released later (H03 covers that) |
| H02 | Unsupported asynchronous HA rejection | Locally verified | `verify_durability` refuses async sync mode; `single_node` is explicit | 431ebf95 | `test_asynchronous_primary_cannot_acknowledge...`, `test_explicit_single_node_mode...` | `single_node` is an explicit opt-in, not HA |
| H03 | Post-commit replication acknowledgement barrier | Locally verified | `pg_ledger.rs` (`confirm_standby_flush`) | 431ebf95 | `test_clearing_the_synchronous_setting_must_not_release_a_pending_acknowledgement`, `test_a_refused_acknowledgement_is_recovered...` | The barrier waits up to `AIGOV_DB_CONFIRM_TIMEOUT_MS`; a standby that flushes but later fails is not covered |
| H04 | Protection against synchronous configuration changes | Locally verified | barrier (H03) plus guard (H01) | 431ebf95 | the two tests above | The configuration itself is not locked; an operator can change it, and the barrier refuses disclosure |
| H05 | Durability across retries and recovery | Locally verified | `duplicate_response` runs the barrier before disclosure | 431ebf95 | `test_a_refused_acknowledgement_is_recovered_by_an_idempotent_retry_with_exactly_one_authorization` | Recovery needs the owner to restore a synchronous standby |
| H06 | Safe promotion candidate selection | Locally verified | `python/aigov_py/failover.py` (`eligible_candidates`, `select_promotion_candidate`) | 21a2c805 | `test_failover_procedure_dpv.py` (3), cycle tests | Selection by received WAL only; no quorum of standbys |
| H07 | Preservation of acknowledged transactions during failover | Locally verified | candidate eligibility (H06) and the barrier (H03) | 21a2c805 | `test_full_failover_fence_promote_reconnect_and_rejoin`, `test_synchronous_failover_under_load...` | Holds for acknowledged transactions when the candidate was eligible; not zero-data-loss HA (see scope note) |

## Fencing

| ID | Requirement | Status | Evidence path | Verified commit | Test coverage | Remaining limitations |
|---|---|---|---|---|---|---|
| F01 | Three-member etcd quorum | Locally verified | `scripts/fencing/etcd_cluster.sh` | 431ebf95 | `test_fencing_etcd_dpv.py` (9) | Three members on one host |
| F02 | Quorum-backed leadership | Locally verified | `python/aigov_py/fencing_authority.py`, `rust/src/fencing.rs` | 431ebf95 | `test_one_leader_and_epochs_increase...`, `test_concurrent_promotion_has_exactly_one_winner` | Single key per cluster |
| F03 | Monotonic fencing epochs | Locally verified | epoch = leader key `create_revision` | 431ebf95 | `test_one_leader_and_epochs_increase_across_leaderships` | Depends on etcd revision monotonicity |
| F04 | Stale-primary authorization rejection | Locally verified | `rust/src/fencing.rs` (`epoch_for_issuance`), `aigov_api.rs` | 431ebf95 | `test_stale_primary_must_not_authorize_after_promotion` (converted, passing) | Stale issuance is refused before recording; a stale primary can still write its own database (F11) |
| F05 | Independent executor authority verification | Locally verified | `python/aigov_py/fencing_authority.py` (`authorization_accepted`) | 431ebf95 | `test_authority_transfer_makes_the_old_epoch_stale...` | Python reference executor, not a deployed service |
| F06 | Quorum-loss fail-closed behavior | Locally verified | `fencing.rs` (TTL and quorum checks) | 431ebf95 | `test_quorum_loss_stops_issuance...`, `test_quorum_loss_fails_closed_for_every_action` | Recovery requires the quorum's confirmation (see fencing invariants I4) |
| F07 | End-to-end replay protection | Locally verified | `python/aigov_py/fenced_target.py` (single-use record, epoch check) | 431ebf95 | `test_fenced_target_dpv.py` (11), end-to-end test | Only for targets the system controls (G16) |
| F08 | Automated safe failover | Locally verified | `python/aigov_py/failover.py` (`fence_and_promote`, `attach_target_to_authority`) | 21a2c805 | `test_failover_cycle_dpv.py`, `test_failover_scenarios_dpv.py` (6) | No single command; the steps are functions run in order by the operator or a test |
| F09 | Safe former-primary rejoin | Locally verified | `failover.py` (`rejoin_as_standby`, `_ensure_clean_shutdown`) | 21a2c805 | full cycle (real `pg_rewind`), repeated cycles, failed rejoin | Requires `wal_log_hints` or checksums; a failed rewind leaves the node stopped |
| F10 | End-to-end asymmetric partition testing | Locally verified | `python/tests/test_asymmetric_partition_dpv.py` (directional TCP proxies in front of etcd members) | b2930fc2 | Three tests: reply blackhole, minority of cut links, upstream blackhole | Local proxies on one host. Not a multi-host network |
| F11 | Infrastructure fencing / STONITH | Implemented (reference and simulated provider adapter) | `python/aigov_py/infra_fencing.py` (contract); `LocalProcessFencer`; `python/aigov_py/fencing_gcp.py` (Compute Engine adapter); `docs/release/` (see note) | 93ec60a2 | 8 local tests (`test_infra_fencing_dpv.py`); 5 simulated-provider tests (`test_fencing_gcp_adapter_dpv.py`) | The GCP adapter is verified against a simulated client only. No GCP resource was touched. Real provider validation needs approval, a project, and a service account |

## Governance and security

| ID | Requirement | Status | Evidence path | Verified commit | Test coverage | Remaining limitations |
|---|---|---|---|---|---|---|
| G01 | Ed25519 signed policy bundles | Locally verified | `aigov_py/policy_bundle_signing.py`, `rust/src/policy_*` | 431ebf95 | governance tests | Signing keys are test keys in the suite |
| G02 | Policy anti-rollback | Locally verified | `policy_anchor.rs`, watermark | 431ebf95 | `test_governance_http.py` (rollback refusal) | Depends on G03 |
| G03 | Independent trust root | Incomplete (partial verification) | `python/tests/test_cross_organization_key_trust.py` (PR #514 lineage, merged in staging); `python/tests/test_trust_root_lifecycle_dpv.py` (4 tests) | 93ec60a2 | Pinning, exchange, rotation, revocation (existing); rollback refused as `anchor_log_behind`; substitution under another root refused as `request_signature_invalid`; tampered event refused; eight concurrent consumers agree | Root rotation of the trust root itself, and retirement of a stale root (`retired_after_seq`), are not exercised by a test. No independent root is provisioned. PR #537 trust-root evidence is not reconciled line by line |
| G04 | Key rotation and revocation | Locally verified | `key_registry.rs`, governance tests | 431ebf95 | `test_key_rotation_during_issuance...`, `test_key_revocation...` | Registry is local |
| G05 | OIDC authentication | Locally verified (controlled issuer, distributed) | `python/tests/test_oidc_distributed_dpv.py` (6 tests); `rust/src/oidc.rs`; `rust/tests/oidc_gate_http.rs` (gate only) | 93ec60a2 | Two Core processes on one database validate tokens from a loopback issuer: concurrent single-use authorization across cores; issuer, audience, expiry mismatches refused on both cores; JWKS rotation (refused before publication, accepted after); workload impersonation refused; workload approval refused; principal removed from rules refused after restart. Human approval: authenticated and role-checked, with the policy's governance requirement the only refusal | Controlled issuer on loopback, not a production identity provider. Human approvals are recorded by database injection for setup (the HTTP approval path needs a governance chain). Not network-isolated from the issuer |
| G06 | Role-based authorization | Locally verified | principals configuration, `aigov_api.rs` | 431ebf95 | `test_pg_multihost_http.py` (role checks) | Roles are configured, not managed |
| G07 | Human approval enforcement | Locally verified | `execution_authorization::approval_refusal` | 431ebf95 | approval tests across the multi-host suite | Approval content is not verified beyond its recorded event |
| G08 | Trusted Execution SDK | Locally verified (Python 3.10, 3.11, 3.12) | `scripts/sdk/downstream_check.py`; wheel built from `python/`; fencing modules in `aigov_py` | 93ec60a2 | Installed wheel (not source) under each declared version: strict fenced apply on PostgreSQL, replay applies nothing, stale epoch refused and writes nothing, unsupported target refused in strict mode, unfenced request refused, authority accepts current and refuses stale epoch against real etcd | Crash recovery of the SDK is not covered by the downstream check. Python versions beyond 3.10 to 3.12 are not tested |
| G09 | Executor crash recovery | Locally verified | `test_fenced_target_dpv.py` (unknown outcome and retry) | 431ebf95 | retry-after-unknown tests | Executor is the Python reference |
| G10 | Policy activation crash testing | Locally verified | `test_policy_activation_crash_dpv.py` (4 boundaries) | 431ebf95 | 4 boundaries, with recovery and refusal checks | Kill before the anchor is covered by the fault points; no hardware failure |
| G11 | Release binary fault-injection exclusion | Locally verified | `scripts/check_no_fault_injection.py`, `test_release_rejects_test_switches.py` | 431ebf95 | 4 refusal tests; artifact check | Staging exception exists only in the fault build |
| G12 | Tenant isolation | Locally verified | tenant checks in `aigov_api.rs`, cross-tenant tests | 431ebf95 | `test_pg_multihost_http.py` (tenant tests), `test_event_id_cross_tenant_dpv.py` | Single database for all tenants |
| G13 | Final adversarial security review | Incomplete | `docs/audit/adversarial-review-2026-11-30.md` (paths P1 to P6, findings A1 to A5 fixed, residuals R-1 to R-5); status-endpoint stale-epoch regression (`test_fencing_core_dpv.py`) | 93ec60a2 | Tests for A1 to A5. OIDC and trust-root code reviewed in this pass: no security defect found. The full regression found an availability defect in the fencing retry budget (A3 follow-up: budget TTL/2 refused issuance in about half of runs during an etcd leader election); fixed to 2/3 TTL and re-run 6 of 6 | Internal and single-author, not an independent review. Residuals R-1 to R-5 open. Not a final review |
| G14 | Approval revocation and exact action binding | Locally verified | `APPROVAL_REVOKED` path, `args_binding_hash` | 431ebf95 | `test_a_revoked_approval_refuses_the_retry...` | Binding covers the args hash the caller supplies |
| G15 | Independent external security audit | Blocked | — | — | — | Not commissioned; needs owner decision |
| G16 | Atomic target-side fencing and TOCTOU protection for supported targets | Locally verified (controlled targets only) | `fenced_target.py`; strict mode refuses unsupported targets | 431ebf95 | `test_fenced_target_dpv.py` (11) | Arbitrary third-party APIs are not fenced; strict mode refuses them |

## Testing and infrastructure

| ID | Requirement | Status | Evidence path | Verified commit | Test coverage | Remaining limitations |
|---|---|---|---|---|---|---|
| T01 | Rust regression suite | Locally verified | `rust/tests/`, `cargo test --locked` | 431ebf95 | 516 passed, 0 failed | — |
| T02 | Python regression suite | Locally verified | `python/tests/` | 431ebf95 | 1459 passed, 0 failed, 121 skipped, 2 errors (Docker) | Skips need Docker, a fault build, or environment variables |
| T03 | Test database isolation | Locally verified | `python/tests/pg_guard.py`, `test_pg_guard.py` | 431ebf95 | guard tests | — |
| T04 | Concurrent database cleanup isolation | Locally verified | `pg_guard.claim_owner` (file lock), `conftest.py` | 431ebf95 | `test_test_owner_isolation.py` (two processes, same inherited owner) | Locks are per host |
| T05 | Branding CI check | Locally verified; CI-wired | `python/tests/test_branding_namespace.py`, `.github/workflows/python-aigov.yml` | 431ebf95 | passes on the working tree | — |
| T06 | Local staging simulation | Locally verified | `scripts/staging_policy_verify.py` (local mode) | 431ebf95 | 66 checks (local) | Live mode blocked (T14) |
| T07 | Customer pilot tests | Locally verified (binary mode) | `examples/customer-pilot/pilot.py run --binary` | b2930fc2 | 'all checks passed' against the release binary on a session-owned PostgreSQL database (dropped afterwards) | Docker mode not run (Docker blocked) |
| T08 | Helm installation validation | Incomplete | `deployments/` | — | not run | Requires a cluster; not available here |
| T09 | Docker I/O recovery | Blocked | containerd metadata store returns `input/output error` | — | — | Needs approval for a Docker Desktop restart; plan in `docs/reports/multi-host-core-integration-2026-11-29.md` |
| T10 | Remaining container-backed Python tests | Blocked | `test_pg_failure_matrix.py` (restart), `test_pg_restore.py` (pg_dump) | — | 2 errors | Depends on T09 |
| T11 | Resolution of critical strict xfails | Locally verified | converted tests listed under F04, H03, F08 and the promoted-standby procedure test | 431ebf95 | no `xfail` marker remains in `python/tests` (checked) | None remaining. Earlier critical violations are now passing regression tests |
| T12 | Independent Linux VM validation | Blocked | — | — | — | Deferred: disk headroom and download approval |
| T13 | Multi-machine validation | Blocked | — | — | — | Needs separate machines; not available |
| T14 | Live staging revision validation | Blocked (provenance unverified) | read-only Railway evidence (below) | — | — | See "Staging provenance" |
| T15 | Final exact-HEAD CI | Pending | `.github/workflows/` | see "Exact HEAD" | — | Re-run on the final head after this commit |
| T16 | Concurrent etcd test isolation | Locally verified | `conftest.py` (`_isolate_etcd`), `scripts/fencing/etcd_cluster.sh` | 431ebf95 | `test_fencing_isolation_dpv.py` (2) | Ports are chosen by probing, not reserved |

## Reproducibility and formal verification

| ID | Requirement | Status | Evidence path | Verified commit | Test coverage | Remaining limitations |
|---|---|---|---|---|---|---|
| R01 | Same-host Rust binary reproducibility | Locally verified | two clean builds, identical hash `5189b80a…` (earlier pass) | — | repeated clean builds | Same host only |
| R02 | Python wheel reproducibility | Locally verified | two clean builds with `SOURCE_DATE_EPOCH`: identical (`127cff06…`) | — | repeated clean builds | Same host only |
| R03 | Deterministic Python sdist | Locally verified | `scripts/repack_sdist_deterministic.py`; identical (`b1919564…`) | 794bbdef | repeated clean builds | Same host only; repack step is required |
| R04 | SBOM | Locally verified | `docs/release/sbom/` (`rust-core.cdx.json`, `python-aigov.cdx.json`), from `scripts/sbom/generate_sbom.py`, checked by `validate_sbom.py` | b2930fc2 | Rust components checked against `Cargo.lock` exactly (323); CycloneDX structure | Not signed. The Python list is the uv-installed environment, not a hashed lock |
| R05 | TLA+ model checking | Locally verified (bounded) | `formal/FencedAuthority.tla`, `formal/ApprovalLedger.tla`; logs in `docs/evidence/formal/2026-11-30/`; mutants in `mutants/`; reachability in `reachability/` | 93ec60a2 | Procedure model: no error, 2,783 states, depth 21. Ledger model: no error, 15,680 states. Negative control and mutants M1, M2 violate the intended invariants. Reachability probes show every procedure step and consumption are reachable. The first run was vacuous and is corrected (`CORRECTION.md`) | Bounded constants (2 nodes, 2 authorizations, 2 epochs for the procedure model). No proof for unbounded instances |
| R06 | Shared Rust/TLA+ scenarios | Incomplete | `formal/approval-ledger-scenario.json` (PR #537), rendered for TLC by `scripts/render_approval_ledger_tlc.py`; used by the HTTP test in `test_pg_multihost_http.py` | 93ec60a2 | Approval-ledger scenario is shared by TLC and one HTTP test | No trace is generated by TLC and replayed through the Rust Core or the Python executor. The fencing model has no shared scenario file |
| R07 | Persistent raw benchmark evidence | Locally verified | `docs/evidence/multi-host/` (repetitions, negative controls, validation outcomes) | 72ddc17d | evidence files | Benchmarks were run on one host |
| R08 | Container reproducibility | Blocked | Dockerfile carries `AIGOV_BUILD_REVISION` label | — | — | Needs Docker (T09) |
| R09 | Independent-machine reproducibility | Blocked | — | — | — | Needs a second machine |
| R10 | Formal implementation correspondence | Incomplete | `docs/architecture/formal-correspondence.md`: what is machine-checked, tested, and unproven, with the invariant-to-test table | 93ec60a2 | The mapping is written and each mapped test is named | No refinement proof. The correspondence is by name and by test. Trace replay is not built |
| R11 | Signed release provenance | Implemented (keyless workflow prepared, not run; ephemeral-key tooling tested) | `.github/workflows/release-provenance.yml` (manual dispatch); `docs/release/keyless-provenance.md`; `scripts/release/release_signing.py`; `python/tests/test_release_signing_dpv.py` (7) | 93ec60a2 | Ephemeral-key sign and verify tests (tamper, forged sums, wrong signer, unlisted artifact, production-key refusal) | The workflow has not been run. Action references are not pinned to SHAs. No attestation exists |

## Release management

| ID | Requirement | Status | Evidence path | Verified commit | Test coverage | Remaining limitations |
|---|---|---|---|---|---|---|
| L01 | Complete PR #553 | Incomplete | this checklist | — | — | Blocked items above remain |
| L02 | Merge PR #553 into staging | Not started (decision: NO-GO) | — | — | — | Not to be merged in this pass |
| L03 | Update PR #537 | Not started | — | — | — | Out of scope for this pass |
| L04 | Integrated validation of both PRs | Not started | — | — | — | Depends on L03 |
| L05 | Merge PR #537 | Not started (not authorized) | — | — | — | Not to be merged |
| L06 | Final enterprise acceptance | Incomplete | — | — | — | Depends on the blocked items |
| L07 | Owner-approved closure of issue #501 | Not started (issue stays open) | — | — | — | Owner decision |
| L08 | Release candidate 0.4.0-rc.1 | Not started | — | — | — | Depends on L01 to L06 |
| L09 | Signed release artifacts | Blocked | — | — | — | Needs an approved production signing key. None has been created or used |
| L10 | Production deployment | Not started (not authorized) | — | — | — | Not to be deployed |

## Staging provenance (T14, R11)

Read-only evidence, `aigov-staging` project, `staging` environment, service `audit`:

- Latest SUCCESS deployment created `2026-11-24T09:36:18Z`, with `imageDigest` `sha256:c8ccb678…`. Build from `rust/Dockerfile`.
- The build log's `containerimage.digest` equals that `imageDigest`. The build compiled `aigov_audit v0.2.1`, from `/app/rust`.
- The deployment metadata records no source commit, branch, tag, or Git revision. The build log records none either.
- The metadata records a CLI caller (`cliCaller: claude_code`), which indicates a local upload, not a GitHub-connected build.
- Timing candidate, **not a verification**: the staging commit `dee31373` (Revision model) was authored at `2026-11-24 10:35:56 +0100`,
  which is `09:35:56Z`, about 22 seconds before the deployment was created. A local upload can include uncommitted changes, so timing alone
  does not establish the source.
- The `Dockerfile` in that commit does not match the paths in the build log (`/app/rust/...`). The build context is therefore not identified.
- Image labels cannot be read: the image is not pullable from this host (Docker storage fault, T09).

Recorded status: **deployment provenance unverified**. The deployment cannot be tied to a commit from the available evidence.

Missing evidence to establish it: the commit (or archive hash) that was uploaded, or a build-time revision stamp in the image. The
health endpoint now reports `build_revision` for future builds (see R11). A new deployment that carries a revision is required for the
stamp to exist; it needs owner approval and is not performed here.

## Scope changes in this pass

- F11 (infrastructure fencing / STONITH): from "not done" to "implemented (reference)". The local-process reference is not a provider
  integration. Provider integrations remain incomplete.
- H07 and the scope note: the requirement is worded as "preservation of acknowledged transactions", not zero-data-loss HA. Zero-data-loss HA is
  **not claimed**: the guarantee depends on the eligible candidate and on the barrier, and no provider-level synchronous replication audit
  has been performed.
- The earlier 43-item list is reconciled with the 81 IDs below. No item from the earlier list was dropped.

## Reconciliation with the earlier 43-item list

| Earlier # | Item | Canonical ID |
|---|---|---|
| 1 | Idempotent, single-use authorization | D05, F07 |
| 2 | Durability guard before commit | H01 |
| 3 | Acknowledgement barrier before disclosure | H03 |
| 4 | Pending-acknowledgement violation closed | H03, T11 |
| 5 | Tenant-scoped event identifiers | D07 |
| 6 | Activation crash consistency | G10 |
| 7 | Fencing authority | F01, F02 |
| 8 | Epoch bound into the signed payload | F03, F05 |
| 9 | Executor epoch rule | F05 |
| 10 | Duplicate disclosure gated | D05, F04 |
| 11 | External side-effect fencing | G16, F07 |
| 12 | Unsupported targets refused | G16 |
| 13 | Stale-primary issuance refused | F04 |
| 14 | Promoted-standby procedure | F08, T11 |
| 15 | Fenced promotion and attach | F08 |
| 16 | Acknowledged WAL eligibility | H06 |
| 17 | Divergent timeline detection | F09 |
| 18 | Rejoin by pg_rewind | F09 |
| 19 | Failed rejoin leaves the node stopped | F09 |
| 20 | Repeated failover cycles | F08 |
| 21 | Interrupted promotion resumed | F08 |
| 22 | Coordinator loss during promotion | F06, F08 |
| 23 | Concurrent promotion, one authority | F02 |
| 24 | etcd test isolation | T16 |
| 25 | PostgreSQL test-owner isolation | T04 |
| 26 | Test switches refused in release | G11 |
| 27 | Fault-injection artifact check | G11 |
| 28 | Security advisory RUSTSEC-2026-0620 | T01 (dependency update) |
| 29 | DDL boundary for shipped packages | T02 (boundary test) |
| 30 | Sdist byte reproducibility | R03 |
| 31 | Wheel reproducibility | R02 |
| 32 | Rust binary reproducibility | R01 |
| 33 | Container reproducibility | R08 |
| 34 | Independent-machine reproducibility | R09 |
| 35 | Independent-host validation | T12, T13 |
| 36 | Docker recovery | T09 |
| 37 | Staging revision | T14 |
| 38 | Infrastructure fencing (STONITH) | F11 |
| 39 | Formal invariants | R05, R10 |
| 40 | Adversarial security review | G13 |
| 41 | External audit | G15 |
| 42 | Automated failover orchestration | F08 |
| 43 | Release decision | L02, L10 (NO-GO) |

## Corrections in this revision

- **D10** was marked "Locally verified" while its restore test has an error caused by the Docker storage fault. It is now **Blocked**.
- **G05, G08, F10, T07, R04, R05, R11** were previously incomplete or unstated. They are now listed with the evidence that exists.
- **R05** was previously "not done". It is now locally verified for two bounded models.
- No item previously marked implemented has been reclassified as absent. No item is marked independently verified.

## Status counts (computed from the table above)

| Status | Count |
|---|---|
| Locally verified (includes "bounded" and "binary mode" qualifiers) | 54 |
| Implemented (not verified end to end) | 2 |
| Blocked | 10 |
| Incomplete | 7 |
| Pending (CI on the final head) | 1 |
| Not started | 7 |
| **Total** | **81** |

Independently verified: **0**. Each "locally verified" item states its own qualifier in the Status column.

## Exact HEAD

Code head for the verification in this checklist: `93ec60a2` (the same tree was `c6c80177` before a rebase onto a later remote commit; the content is identical). The full Python regression and `cargo test --locked` both ran on this tree.

- Python (`python/tests`, PostgreSQL 16, etcd 3.7.4, Python 3.x venv): 1495 passed, 121 skipped, 2 errors. Both errors are Docker container
  pulls (`postgres:16-alpine`) failing in the Docker daemon (blocked item T10/T16); they are environment failures, not test failures.
- Rust (`cargo test --locked`): 516 passed, 0 failed, 40 ignored.
- Flaky test found and fixed in this pass: `test_one_coordinator_member_down_keeps_authority_and_epoch` (budget raised, see G13).
- CI on `67e7b6c5` (the code head after the rebase): 14 runs completed with success, including `Multi-host PostgreSQL authorization`,
  `Formal invariants`, `python-aigov` and `container-runtime`. `CLA Assistant` was skipped. No run failed.
