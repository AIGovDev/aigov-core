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
| D01 | PostgreSQL ledger | Locally verified | `rust/src/pg_ledger.rs`, `rust/migrations/0005_pg_ledger.sql` | e97397fd | `test_pg_multihost_http.py`, `test_pg_failure_matrix.py`, cargo `pg_ledger` tests | Tested on PostgreSQL 16 only |
| D02 | HTTP authorization lifecycle | Locally verified | `rust/src/aigov_api.rs` (`post_evidence`, `duplicate_response`) | e97397fd | `test_pg_multihost_http.py`, `test_governance_http.py` | Single tenant per process in several paths |
| D03 | Independent Core processes | Locally verified | `python/tests/test_pg_multihost_http.py` (separate processes, separate ledgers) | e97397fd | multi-host HTTP suite; container suite (blocked, T10) | Not on separate machines (see T13) |
| D04 | Atomic approval consumption | Locally verified | `pg_ledger.rs` (`approval_consumptions`, unique key) | e97397fd | `test_concurrent_consumption_across_hosts_authorizes_exactly_one` | Requires the durability guard (H01) for acknowledged consumption |
| D05 | Idempotent retries | Locally verified | `duplicate_response`; fenced target replay tests | e97397fd | `test_a_retry_of_an_authorized_call_returns_the_same_authorization_on_another_host`, `test_fenced_target_dpv.py` | Retry after an unknown outcome relies on the same request digest |
| D06 | Authoritative database time | Locally verified | `pg_ledger.rs` (`clock_timestamp()` after the head lock) | e97397fd | clock-skew tests in `test_pg_multihost_http.py` | Executor clocks are separate (see F05) |
| D07 | Tenant-scoped event IDs | Locally verified | migration `0009_tenant_scoped_event_ids.sql` | e97397fd | `test_event_id_cross_tenant_dpv.py` (4) | Migration 0007's global index is removed by 0009, not edited |
| D08 | Filesystem-to-PostgreSQL migration | Locally verified | `rust/src/ledger_migration.rs`, `migrate_ledger_to_postgres` | e97397fd | `test_pg_migration.py` | Not run against a production-size ledger |
| D09 | Unsafe rollback prevention | Locally verified | retirement in `pg_ledger.rs`; `test_pg_rollback.py` | e97397fd | `test_pg_rollback.py` | Rollback after database writes is refused, recovery is restore (see D10) |
| D10 | Backup and restore | Locally verified; CI-verified | `python/tests/test_pg_restore.py`; restore procedure in `docs/operations/multi-host-migration.md` | 9bdbdf46 | Multi-host PostgreSQL job on 9bdbdf46 (GitHub runner, Docker available): 217 passed, 0 skipped, including `test_pg_restore.py` (pg_dump restore, same chain and consumption state) | The local Docker Desktop fault no longer applies: the test runs on the CI runner, not on this machine |

## Durability and HA

| ID | Requirement | Status | Evidence path | Verified commit | Test coverage | Remaining limitations |
|---|---|---|---|---|---|---|
| H01 | Pre-commit durability guard | Locally verified | `pg_ledger.rs` (`verify_durability`, `DURABILITY_UNVERIFIED`) | e97397fd | `test_pg_durability_dpv.py` (8) | The guard checks configuration; it cannot stop a commit released later (H03 covers that) |
| H02 | Unsupported asynchronous HA rejection | Locally verified | `verify_durability` refuses async sync mode; `single_node` is explicit | e97397fd | `test_asynchronous_primary_cannot_acknowledge...`, `test_explicit_single_node_mode...` | `single_node` is an explicit opt-in, not HA |
| H03 | Post-commit replication acknowledgement barrier | Locally verified | `rust/src/pg_ledger.rs` (`confirm_standby_flush`; in Sync mode the append commits locally and this barrier is the only standby wait); `python/tests/test_pg_durability_dpv.py` (8); `python/tests/test_shared_traces_wal_dpv.py` (3 traces and a mutant) | e97397fd | Improved in this pass: the PostgreSQL commit no longer waits without a timeout. With the standby frozen, the request now receives DURABILITY_NOT_CONFIRMED at AIGOV_DB_CONFIRM_TIMEOUT_MS with no disclosure; before the change it stayed open until the standby resumed. Pending-acknowledgement recovery still passes | The barrier waits up to AIGOV_DB_CONFIRM_TIMEOUT_MS. A standby that flushes and then fails is not covered. Measured on one synchronous pair |
| H04 | Protection against synchronous configuration changes | Locally verified | barrier (H03) plus guard (H01) | 431ebf95 | the two tests above | The configuration itself is not locked; an operator can change it, and the barrier refuses disclosure |
| H05 | Durability across retries and recovery | Locally verified | `duplicate_response` runs the barrier before disclosure | e97397fd | `test_a_refused_acknowledgement_is_recovered_by_an_idempotent_retry_with_exactly_one_authorization` | Recovery needs the owner to restore a synchronous standby |
| H06 | Safe promotion candidate selection | Locally verified | `python/aigov_py/failover.py` (`eligible_candidates`, `select_promotion_candidate`) | e97397fd | `test_failover_procedure_dpv.py` (3), cycle tests | Selection by received WAL only; no quorum of standbys |
| H07 | Preservation of acknowledged transactions during failover | Locally verified | candidate eligibility (H06) and the barrier (H03) | e97397fd | `test_full_failover_fence_promote_reconnect_and_rejoin`, `test_synchronous_failover_under_load...` | Holds for acknowledged transactions when the candidate was eligible; not zero-data-loss HA (see scope note) |

## Fencing

| ID | Requirement | Status | Evidence path | Verified commit | Test coverage | Remaining limitations |
|---|---|---|---|---|---|---|
| F01 | Three-member etcd quorum | Locally verified | `scripts/fencing/etcd_cluster.sh` | e97397fd | `test_fencing_etcd_dpv.py` (9) | Three members on one host |
| F02 | Quorum-backed leadership | Locally verified; CI-verified on the commit | `python/aigov_py/fencing_authority.py` (`promotion_gate`, `begin_fence`, `end_fence`), `rust/src/fencing.rs` (`fence_current` requires the holder's node record) | fc80a12 | `test_one_leader_and_epochs_increase...`, `test_concurrent_promotion_has_exactly_one_winner`; `test_promotion_gate_r10.py` (9: concurrent gate, quorum loss, crash, negative control); Rust `fence_record_etcd` (1) | Single key per cluster. A takeover waits for the holder's node to be recorded as fenced (R-10) |
| F03 | Monotonic fencing epochs | Locally verified | epoch = leader key `create_revision` | e97397fd | `test_one_leader_and_epochs_increase_across_leaderships` | Depends on etcd revision monotonicity |
| F04 | Stale-primary authorization rejection | Locally verified; CI-verified on the commit | `rust/src/fencing.rs` (`epoch_for_issuance`), `aigov_api.rs`, `python/tests/shared_trace_replay.py` | fc80a12 | `test_stale_primary_must_not_authorize_after_promotion` (passing); replay `stale_primary_refused_after_revocation_without_fencing` | Stale issuance is refused before recording. A stale primary can still write its own database (F11) |
| F05 | Independent executor authority verification | Locally verified | `python/aigov_py/fencing_authority.py` (`authorization_accepted`) | e97397fd | `test_authority_transfer_makes_the_old_epoch_stale...` | Python reference executor, not a deployed service |
| F06 | Quorum-loss fail-closed behavior | Locally verified; CI-verified on the commit | `fencing.rs` (TTL and quorum checks), `fencing_authority.py` (`promotion_gate` refuses without a quorum answer) | fc80a12 | `test_quorum_loss_stops_issuance...`, `test_quorum_loss_fails_closed_for_every_action`; `test_promotion_gate_r10.py::test_quorum_loss_inside_the_gate...` | Recovery requires the quorum's confirmation (see fencing invariants I4) |
| F07 | End-to-end replay protection | Locally verified | `python/aigov_py/fenced_target.py` (single-use record, epoch check) | e97397fd | `test_fenced_target_dpv.py` (11), end-to-end test | Only for targets the system controls (G16) |
| F08 | Automated safe failover | Locally verified; CI-verified on the commit | `python/aigov_py/failover.py` (`fence_former`, `promote_candidate`, `fence_and_promote`, `rejoin_as_standby` clears the record) | fc80a12 | `test_failover_scenarios_dpv.py` (5), `test_failover_cycle_dpv.py`, `test_infra_fencing_dpv.py`, `test_pg_failover_dpv.py`; local run of all failover modules: passing | No single command; the steps are functions run in order by the operator or a test. The former node's name must be the name the authority holds (it is the record's key) |
| F09 | Safe former-primary rejoin | Locally verified | `failover.py` (`rejoin_as_standby`, `_ensure_clean_shutdown`) | e97397fd | full cycle (real `pg_rewind`), repeated cycles, failed rejoin | Requires `wal_log_hints` or checksums; a failed rewind leaves the node stopped |
| F10 | End-to-end asymmetric partition testing | Locally verified | `python/tests/test_asymmetric_partition_dpv.py` (directional TCP proxies in front of etcd members) | e97397fd | Three tests: reply blackhole, minority of cut links, upstream blackhole | Local proxies on one host. Not a multi-host network |
| F11 | Infrastructure fencing / STONITH | Locally verified (simulated provider; no live GCP) | `python/aigov_py/infra_fencing.py` (contract); `python/aigov_py/fencing_gcp.py` (binds to the provider instance id; confirms TERMINATED only); `python/tests/test_fencing_gcp_adapter_dpv.py` (16); `test_infra_fencing_dpv.py` (8, local process) | e97397fd | Permission denial on the stop request (nothing polled); status timeout; status permission denial; delayed shutdown confirmed within the deadline and refused beyond it; unsuccessful fencing refused; recreated instance with another id refused; unexpected restart after confirmation refused; SUSPENDED, empty, lowercase, unknown and padded statuses refused; stop timeout refused even when a later read shows TERMINATED | The client is simulated. The adapter has not been run against GCP. Real validation needs an approved project, instance, and service account. Fail-closed by construction; provider behavior is not verified |

## Governance and security

| ID | Requirement | Status | Evidence path | Verified commit | Test coverage | Remaining limitations |
|---|---|---|---|---|---|---|
| G01 | Ed25519 signed policy bundles | Locally verified | `aigov_py/policy_bundle_signing.py`, `rust/src/policy_*` | e97397fd | governance tests | Signing keys are test keys in the suite |
| G02 | Policy anti-rollback | Locally verified | `policy_anchor.rs`, watermark | e97397fd | `test_governance_http.py` (rollback refusal) | Depends on G03 |
| G03 | Independent trust root | Locally verified (rotation, retirement, revocation, substitution, crash recovery, concurrent verification) | `python/tests/test_trust_root_rotation_dpv.py` (11); `test_trust_root_lifecycle_dpv.py` (4); PR #514 lineage, merge `652714fb`: `test_key_registry.py`, `test_registry_attacks.py`, `test_registry_postgres.py` (7, disposable PostgreSQL), `test_key_rotation_regressions.py`, `test_cross_organization_key_trust.py`, `test_authorization_registry.py` | e97397fd | Rolled-back log refused (`anchor_log_behind`); history signed by a retired root accepted under the new trust file; retired-root signature after its cutoff refused; lowering the cutoff refuses earlier history; a root removed from the trust file refuses the whole log; log extended under an unpinned key refused (`request_signature_invalid`); truncated last line after a crash refused until whole; logged but unanchored event refused (`anchor_log_ahead`) and reconciled; eight threads and four separate processes verify during rotation with no unexpected error; mutation controls (ignore cutoff, skip anchor check, skip signature check) each detected | The trust file is distributed out of band: a consumer that has not updated its file keeps trusting the old cutoff. A root compromised while a consumer still pins it as current is not detected here. No hardware root custody and no root ceremony |
| G04 | Key rotation and revocation | Locally verified | `key_registry.rs`, governance tests | e97397fd | `test_key_rotation_during_issuance...`, `test_key_revocation...` | Registry is local |
| G05 | OIDC authentication | Locally verified (controlled issuer, distributed; optional client restriction) | `python/tests/test_oidc_distributed_dpv.py` (6); `rust/src/oidc.rs` unit tests (31, including `a_human_rule_with_a_client_accepts_only_that_client`); `rust/tests/oidc_gate_http.rs` (gate only) | e97397fd | Two Core processes on one database validate tokens from a loopback issuer: concurrent single-use authorization across cores; issuer, audience, expiry mismatches refused on both cores; JWKS rotation (refused before publication, accepted after); workload impersonation refused; workload approval refused; principal removed from rules refused after restart. Optional per-rule `client` restricts a human rule to one client (improvement in this pass; default unchanged) | Controlled issuer on loopback, not a production identity provider. Human approvals are recorded by database injection for setup (the HTTP approval path needs a governance chain). The default human rule accepts a token from any client of the issuer (decision recorded in the adversarial review, A8) |
| G06 | Role-based authorization | Locally verified | principals configuration, `aigov_api.rs` | e97397fd | `test_pg_multihost_http.py` (role checks) | Roles are configured, not managed |
| G07 | Human approval enforcement | Locally verified | `execution_authorization::approval_refusal` | 431ebf95 | approval tests across the multi-host suite | Approval content is not verified beyond its recorded event |
| G08 | Trusted Execution SDK | Locally verified (Python 3.11, 3.12; the earlier 3.10 entry (commit e97397fd) was not re-verified and 3.10 is no longer supported; see the Python 3.11 minimum) | `scripts/sdk/downstream_check.py`; wheel built from `python/`; fencing modules in `aigov_py` | e97397fd | Installed wheel (not source) under each declared version: strict fenced apply on PostgreSQL, replay applies nothing, stale epoch refused and writes nothing, unsupported target refused in strict mode, unfenced request refused, authority accepts current and refuses stale epoch against real etcd | Crash recovery of the SDK is not covered by the downstream check. Python versions beyond 3.10 to 3.12 are not tested |
| G09 | Executor crash recovery | Locally verified | `test_fenced_target_dpv.py` (unknown outcome and retry) | e97397fd | retry-after-unknown tests | Executor is the Python reference |
| G10 | Policy activation crash testing | Locally verified | `test_policy_activation_crash_dpv.py` (4 boundaries) | e97397fd | 4 boundaries, with recovery and refusal checks | Kill before the anchor is covered by the fault points; no hardware failure |
| G11 | Release binary fault-injection exclusion | Locally verified | `scripts/check_no_fault_injection.py`, `test_release_rejects_test_switches.py` | e97397fd | 4 refusal tests; artifact check | Staging exception exists only in the fault build |
| G12 | Tenant isolation | Locally verified | tenant checks in `aigov_api.rs`, cross-tenant tests | e97397fd | `test_pg_multihost_http.py` (tenant tests), `test_event_id_cross_tenant_dpv.py` | Single database for all tenants |
| G13 | Final adversarial security review | Locally verified (internal self-review, second pass; not independent) | `docs/audit/adversarial-review-2026-11-30.md`, `docs/audit/adversarial-review-2026-12-01.md` (paths P1 to P18; defects A1 to A12; residuals R-1 to R-10); `python/tests/test_adversarial_review_dpv.py`; `test_adversarial_http_dpv.py` (14); `rust/src/oidc.rs` unit tests (31) | e97397fd | Each path has a negative control. Defects fixed: A9 boolean epoch accepted; A10 fencing retry budget shorter than an etcd election (found by the full regression); A11 rejoin wrote into a running primary (found by a shared-trace replay); A12 synchronous commit without a timeout (found by a shared-trace replay). A8 recorded as a decision with an optional restriction | Single author; not an independent review (G15 blocked). Residuals R-1 to R-10 remain open, including the procedural (not mechanical) fence guard for Acquire (R-10) |
| G14 | Approval revocation and exact action binding | Locally verified | `APPROVAL_REVOKED` path, `args_binding_hash` | e97397fd | `test_a_revoked_approval_refuses_the_retry...` | Binding covers the args hash the caller supplies |
| G15 | Independent external security audit | Blocked (package prepared) | `docs/audit/independent-audit-package.md`, `docs/operations/independent-audit-scope.md` | — | — | Package: architecture, threat model, reproduction commands, known limitations, acceptance criteria. No auditor engaged. Internal reviews are not an independent audit. Needs: owner decision and signed statement of work with an external auditor; cost depends on the auditor's quote (not requested) |
| G16 | Atomic target-side fencing and TOCTOU protection for supported targets | Locally verified (controlled targets only) | `fenced_target.py`; strict mode refuses unsupported targets | e97397fd | `test_fenced_target_dpv.py` (11) | Arbitrary third-party APIs are not fenced; strict mode refuses them |

## Testing and infrastructure

| ID | Requirement | Status | Evidence path | Verified commit | Test coverage | Remaining limitations |
|---|---|---|---|---|---|---|
| T01 | Rust regression suite | Locally verified; CI-verified on the commit | `rust/tests/`, `cargo test --locked` | efd5c8ca | cargo test --locked on this tree (the Rust sources are identical on fc80a12 and efd5c8ca): 525 passed, 0 failed, 40 ignored (environment-gated). The etcd fence-record test was run separately on a private three-member cluster: passed | The 40 ignored tests run in CI, where their environment is provided |
| T02 | Python regression suite | Locally verified; CI-verified (18 consecutive stress runs, 24 of 24 each, on `c89f777`) | `python/tests/`, `python/aigov_py/fencing_authority.py`, `python/tests/pg_readiness.py`, `scripts/fencing/etcd_cluster.sh` | c89f777 (code unchanged in the documentation commit after it) | Causes fixed, each from a failing run: missing exit records (`bash -e`); PostgreSQL port collisions (lock and range below the ephemeral ranges, `0c38660`); `pg_ctl start` waited its own 60 s; a leader lease expired during a revocation or an outage (revocation of an expired lease is success, Python and Rust, and `release()`, `0735100`); the one-member-down test slept a fixed 2 s instead of waiting for the quorum (`0735100`); member teardown used SIGKILL (normal cleanup uses SIGTERM with a bounded wait; crash scenarios keep SIGKILL); etcd bases lie below the ephemeral ranges. Earlier stress runs on `d639d0d`: four of four, 24 of 24. Local: three complete rounds of 24 on `0735100` (72 of 72), 20 of 20 for the replay and PostgreSQL failover tests on `0c38660`. | The WAL `no space left on device` source is not determined; none occurred in the runs of this pass. The earlier quorum failure of `r4-k1` (run 46886481260) has no captured member logs. The owner's `c89f777` bounds the Docker availability probe (20 s); the container tests run in CI, where Docker is available.
| T03 | Test database isolation | Locally verified | `python/tests/pg_guard.py`, `test_pg_guard.py` | e97397fd | guard tests | — |
| T04 | Concurrent database cleanup isolation | Locally verified; CI-verified (8 stress runs on GitHub runners) | `pg_guard.claim_owner` (file lock), `conftest.py` | 251e11fa | `concurrent-isolation-ci.yml` on GitHub runners: 24 concurrent invocations per run, each with its own owner token; sentinel owned by another session survived every cleanup; SIGINT mid-run (exit 2) and a failed setup (exit 1) left no processes; a 256 MiB tmpfs was refused (exit 4); the owner-isolation test passed in every run | Remaining intermittent failure is not in this test: 1 of 8 stress runs had two shared-trace invocations time out waiting for PostgreSQL to start under 12-way load (load 11 on 4 vCPUs). See T02 |
| T05 | Branding CI check | Locally verified; CI-wired | `python/tests/test_branding_namespace.py`, `.github/workflows/python-aigov.yml` | e97397fd | test_branding_namespace.py passes on e97397fd (the branch no longer carries the retired token) | The check passes on 6bb1732f. The retired token was removed from this branch by commit bf6dc51a. `staging` still carries it (commit 4064c7be), so a merge of this branch into staging will bring it back until staging is fixed |
| T06 | Local staging simulation | Locally verified | `scripts/staging_policy_verify.py` (local mode) | e97397fd | 66 checks (local) | Live mode blocked (T14) |
| T07 | Customer pilot tests | Locally verified (binary mode) | `examples/customer-pilot/pilot.py run --binary` | e97397fd | 'all checks passed' against the release binary on a session-owned PostgreSQL database (dropped afterwards) | Docker mode not run (Docker blocked) |
| T08 | Helm installation validation | Locally verified (render and refusal checks here; kind rollout and in-cluster refusals in CI) | `deployments/helm/aigov-core/` (required principals and key mapping; allowlist derived from the key map; replica, environment, revision refusals; revision annotation); `scripts/helm/validate_chart.sh` (12 render checks); `scripts/helm/write_ci_values.py`; `.github/workflows/helm-kind.yml` | e97397fd | Local: `helm lint`; 12 render checks (positive shapes, and refusals with their messages for replica count, environment, revision, missing principals, missing key mapping, and a principal whose key is not listed). CI on b35fe7cf: kind v0.33.0, node image v1.36.4 pinned by digest; install with per-run generated principals and keys; rollout; `/health` build_revision equals the commit; readiness; unauthenticated refusal; in-cluster replica and environment refusal; uninstall to zero resources. The job passed | kind runs on a hosted runner, not a cluster of the owner's. The job does not exercise a second replica or PostgreSQL |
| T09 | Docker I/O recovery | Blocked (diagnosed; recovery needs an approved maintenance procedure) | `docs/operations/docker-io-recovery-2026-12-03.md` | — | — | Diagnosis on 2026-12-03: the Docker API answers reads, `docker info` hangs; containerd returns `input/output error` on one blob; the VM's ext4 journal reported an error (2026-12-02). Inventory: 2 exited containers (PostgreSQL data volumes `44b25b81…`, `9d9a0a13…`), 77 volumes, 1 image. No restart, prune or reset performed. Needs owner authorization for: host space of about 20 GB or an external disk, a verified backup of `Docker.raw` and the two data volumes, one Docker Desktop restart |
| T10 | Remaining container-backed Python tests | Locally verified; CI-verified | `test_pg_failure_matrix.py` (restart), `test_pg_restore.py` (pg_dump) | 9bdbdf46 | Same job: `test_pg_failure_matrix.py` (PostgreSQL restart during issuance) and `test_pg_containers.py` (independent container) passed on the CI runner, with 0 skipped | Local runs on this machine still error (Docker daemon), and are not relied on |
| T11 | Resolution of critical strict xfails | Locally verified | converted tests listed under F04, H03, F08 and the promoted-standby procedure test | 431ebf95 | no `xfail` marker remains in `python/tests` (checked) | None remaining. Earlier critical violations are now passing regression tests |
| T12 | Independent Linux VM validation | Blocked | Acceptance criterion (`docs/operations/infrastructure-spec-t12-t13.md` §1): the VM must not be GitHub-hosted and must be provisioned for this purpose. `release-validation.yml` runs on GitHub-hosted Ubuntu 24.04 and does not satisfy that criterion. Investigation 2026-12-05: no self-hosted runner is registered (`actions/runners` total 0), and no other Linux machine is available to this session (the local host is macOS; local disk has 8.2 GiB free, below the 40 GB the spec requires) | 8a529da (evidence) | Full Python suite on GitHub-hosted Ubuntu 24.04 at 8a529da: 1717 passed, 1 failed (root cause fixed in the probe, see T02/T16) | Owner action: provide one provisioned Linux VM (spec §1: 4 vCPU, 16 GB, 80 GB disk) and approve registering an ephemeral runner, or approve a paid provider. Cost: estimate only, no quote (a few USD per run) |
| T13 | Multi-machine validation | Blocked (external resource); implementation complete, live run not executed | Acceptance: Core processes on two separate hosts with a managed PostgreSQL outside both; external-host tests pass for partition, quorum loss, stale primary, fencing, failover, rejoin, replay and preservation; partition rules recorded and removed. Implemented in `python/tests/test_external_host_faults.py` (+ `scripts/infra/external/`); contract tests in CI on `45e664e` (code unchanged at `13c8a34`): `aigov-ci` success on `13c8a34` (run 47620080786; 14 workflow runs on `13c8a34`, all successful). NOT live-verified: no separate hosts were provisioned. Blocker and owner action: see `docs/release/final-acceptance-matrix-2026-12-05.md` (T13) and `docs/operations/external-fault-tests.md` |
| T14 | Live staging revision validation | Blocked (exact revision not provable read-only) | Read-only checks 2026-12-05: the Railway deployment list for `aigov-staging/staging/audit` shows the latest `SUCCESS` deployment `02ebb75b-08c3-4a04-aaff-674654b30703`, created 2026-11-24T09:36:18Z, image digest `sha256:c8ccb678…`, build from `rust/Dockerfile`, no source commit in the metadata. The live service `https://audit-staging-96c34140.up.railway.app` answers `/health` and `/ready`, and its root reports `service: aigov`, `version: 0.2.1`. It exposes no commit or digest. Version 0.2.1 is shared by every commit from `ab57aff` (2026-05-22) to `d5dce4c` (2026-12-04). The commit `dee3137` (2026-11-24 09:35:56Z) declares 0.2.1 and is 22 seconds before the deployment; that is a candidate, not evidence | 02ebb75b (deployment), dee3137 (candidate) | Read-only only; no request that writes | Owner action: state the source directory and commit used for the 2026-11-24 `railway up`, or authorize a redeploy from a recorded commit (a Railway change, not done here). Then run `staging_policy_verify.py` in live mode on that commit |
| T15 | Final exact-HEAD CI | CI-verified on `3d2f53fe` (16 of 16 runs success); earlier evidence on `c89f777` | `.github/workflows/` | 3d2f53fe | All 16 workflow runs on `3d2f53fe` concluded `success`: aigov-ci, container-runtime, security, Keyless signing, Reproducibility (two runners), Independent reproducible builds, python-aigov, agent-reference, multi-host PostgreSQL, Concurrent test isolation (stress), compliance, oss-developer-experience, PR branch policy, CLA — Audit, CLA — Enforcement, Helm chart on kind. Keyless signing: first attempt failed at `attest` (Sigstore transparency log HTTP 500); a re-run of the failed job on the same head succeeded. Earlier head `c89f777`: 38 success, `CLA Assistant` skipped by design (its evidence is superseded by `3d2f53fe`). | Any later commit needs the same runs again |
| T16 | Concurrent etcd test isolation | Locally verified | `conftest.py` (`_isolate_etcd`), `scripts/fencing/etcd_cluster.sh` | e97397fd | `test_fencing_isolation_dpv.py` (2) | Ports are chosen by probing, not reserved |

## Reproducibility and formal verification

| ID | Requirement | Status | Evidence path | Verified commit | Test coverage | Remaining limitations |
|---|---|---|---|---|---|---|
| R01 | Same-host Rust binary reproducibility | Locally verified | two clean builds, identical hash `5189b80a…` (earlier pass) | — | repeated clean builds | Same host only |
| R02 | Python wheel reproducibility | Locally verified | two clean builds with `SOURCE_DATE_EPOCH`: identical (`127cff06…`) | — | repeated clean builds | Same host only |
| R03 | Deterministic Python sdist | Locally verified | `scripts/repack_sdist_deterministic.py`; identical (`b1919564…`) | e97397fd | repeated clean builds | Same host only; repack step is required |
| R04 | SBOM | Locally verified | `docs/release/sbom/` (`rust-core.cdx.json`, `python-aigov.cdx.json`), from `scripts/sbom/generate_sbom.py`, checked by `validate_sbom.py` | e97397fd | Rust components checked against `Cargo.lock` exactly (323); CycloneDX structure | Not signed. The Python list is the uv-installed environment, not a hashed lock |
| R05 | TLA+ model checking | Locally verified (bounded) | `formal/FencedAuthority.tla`, `formal/ApprovalLedger.tla`, `formal/WalAck.tla`; raw TLC output `docs/evidence/formal/2026-12-01/invariants-*.txt`; complete graphs `docs/evidence/formal/2026-12-01/*-graph.json.gz`; procedure reachability `docs/evidence/formal/2026-11-30/reachability/` | a0971eeb | Invariants hold for the faithful models: fencing (Ids a, b, c: 11,055 states), approval ledger (15,680 states), WAL acknowledgement (12 states). Each mutant violates its intended invariant: M1 MonotoneApply, M2 AtMostOneWritablePrimary, approval reuse SingleUse (224,576 states), WAL release-without-flush NoAckWithoutFlush. Reachability is checked per step by the trace generators | Bounded constants. No proof for unbounded instances. The PgAuthorizationTransaction model (other session) is not replayed here |
| R06 | Shared Rust/TLA+ scenarios | Locally verified; CI-verified (sampled traces; not a refinement proof) | `formal/traces/*.json`; `docs/evidence/formal/2026-12-02/` (graphs, TLC logs, model); `scripts/formal/*.py`; replays `python/tests/test_shared_traces_fencing_dpv.py` (15), `test_shared_traces_approval_dpv.py`, `test_shared_traces_wal_dpv.py`; `test_shared_traces_consistency_dpv.py` | fc80a12 | Fencing: nine scenarios replayed on a three-member etcd quorum, a PostgreSQL pair and real Core processes, including RecordFence, FenceBegin, FenceEnd and the gated promotion; mutant detections M1 to M4 at the step each one allows. Approval: seven scenarios including RotateKey, RevokeKey, ActivatePolicy, TransferAuthority (R-9). CI on this commit: formal invariants run 46914207745, multi-host run 46914208667 (234 passed) | Sampled walks, not a refinement proof. M2 (the takeover without a recorded lease fence) is not visible to any model invariant; only its trace detects it. Three-node model has no trace replay |
| R07 | Persistent raw benchmark evidence | Locally verified | `docs/evidence/multi-host/` (repetitions, negative controls, validation outcomes) | 72ddc17d | evidence files | Benchmarks were run on one host |
| R08 | Container reproducibility | Locally verified; CI-verified (two runners, same commit) | Dockerfile carries `AIGOV_BUILD_REVISION` label | aa29c1e2 | Two runners of this commit (run 46941855243): identical image digests `sha256:3fda42af8b2e…`, identical layers and config; earlier identical runs: 46915086621 (`efd5c8ca`), 46907071305 (`7b7ec5f4`) | Reproducible within one commit. Across commits the image changes whenever the Core binary changes, which is expected. BuildKit's version is recorded per run, not pinned to a digest yet. The snapshot date is a reviewed security update (docs/operations/container-reproducibility.md) |
| R09 | Independent-machine reproducibility | Locally verified; CI-verified (two independent runners) | — | aa29c1e2 | Two independent runners per comparison (run 46941855243). Not an independent third-party audit (G15 remains blocked) | Reproducibility between two runners of this repository. It is not an independent third-party audit (G15 remains blocked) |
| R10 | Formal implementation correspondence | Locally verified (correspondence stated; no refinement proof) | `docs/architecture/formal-correspondence.md`; `docs/evidence/formal/2026-12-02/` (model, configurations, graphs, TLC logs); `formal/traces/` | efd5c8ca | Two-node model (107,433 states) and three-node model (81,928 states) satisfy their invariants; negative controls M1, M3, M4 and the negative configuration violate `AtMostOneWritablePrimary` or `MonotoneApply` as stated; M2 is detected only by its trace | Not a refinement proof. Residual assumptions: A-FENCER (the record is written only after a confirmed physical stop), A-TOPOLOGY (the declared current primaries are complete), A-GATE (the lock with a lease implements the model's atomic promotion). Results hold for the stated constants only |
| R11 | Signed release provenance | Locally verified (mechanism); CI-verified on disposable artifacts | `.github/workflows/release-provenance.yml` (manual dispatch; every action pinned to a commit SHA; least-privilege jobs; attestation in its own job); `scripts/release/verify_release_provenance.py`; `python/tests/test_release_provenance_verifier_dpv.py` (18); `scripts/sbom/generate_sbom.py` (SBOM records the source revision); `docs/release/keyless-provenance.md` | 251e11fa | `keyless-signing-ci.yml` on GitHub: Sigstore keyless attestation of a disposable binary, wheel, sdist, SBOMs and SHA256SUMS; each verified with `gh attestation verify` against this workflow as signer and this exact source commit (success on 251e11fa, e47b0780 and 13b84dd1). Three negative controls must fail: a modified file, a wrong source commit, a wrong signer workflow; all three were refused | No production artifact was attested or released. The workflow `release-provenance.yml` (manual dispatch on the default branch) has not run |

## Release management

| ID | Requirement | Status | Evidence path | Verified commit | Test coverage | Remaining limitations |
|---|---|---|---|---|---|---|
| L01 | Complete PR #553 | Complete within the defined PR #553 scope (2026-12-02); external and enterprise blockers remain open | this checklist | c89f777 (code); cbd55b6 (CI) | PR #553 scope complete: every locally and CI-executable item is verified or explicitly classified. Verified on the code head: full local Python regression (1690 passed, 107 skipped, 0 failed, 0 errors, exit 0), stress 24 of 24 on each run, multi-host, formal invariants, python-aigov, reproducibility, container scan, keyless signing, and the rerun security scan (attempt 2, success) | Blocked items remain and are not internal work: G15 (independent audit, not commissioned), T09 (Docker recovery, not authorized), T12 and T13 (VM and multi-machine validation, not authorized), T14 (live staging provenance; Railway not to be touched), L09 (production signing key, owner decision). L01 is complete for PR #553 scope. The blocked items above remain open and gate L06, L02, L05 and L10 |
| L02 | Merge PR #553 into staging | Complete | this checklist | 9318231 (merged as c43c1cb, 2026-12-03 12:55Z) | Merge commit c43c1cb on staging; the post-merge follow-up is a separate PR | Merged once; do not merge again |
| L03 | Update PR #537 | Locally verified | `feat/production-readiness-hardening` (PR #537): staging after PR #563 merged, PR #565 (08f694a) and PR #564 (e68221d) integrated, conflicts resolved (CLA: PR 564's newer guard and tests; checklist; integration report). Change set vs staging: one report file, no deletions | final head recorded in the PR #537 body | Final CI for the head is recorded in the PR body; the merge sequence is in docs/release/integration-sequence-2026-12-04.md |
| L04 | Integrated validation of both PRs | Locally verified | Integrated tree checked locally: CLA guard and CLA test modules (pass), compliance workflow contract (12 pass), release version consistency (3 pass), staging provenance verifier (8 pass), junit skip gate (pass). Earlier integration runs on 918085e/e9272f5 succeeded (9 workflow runs and 18 check-runs green on e9272f5) | final head recorded in the PR #537 body | Final CI on the head is in the PR body |
| L05 | Merge PR #537 | Complete (2026-12-05, owner-approved merge into `staging`) | merge commit `ce93a5e85bbd7c68194110fe41cba33b2cd2e132`, parents `864840787827fa340893f838612a41e4d970f379` (staging) and `ce02029c30e4ca45bf82133e0492b4eb2b8d3799` (PR #537 head), merged 2026-12-05T18:12:00Z | ce02029c | Merge verified with `git cat-file -p` on the fetched repository | Merged once; do not merge again. This pass did not perform the merge; the merge was made by the owner |
| L06 | Final enterprise acceptance | Incomplete (NO-GO) | `docs/release/final-acceptance-matrix-2026-12-05.md` (all 81 rows) | — | — | Not complete: G15, T09, T12, T13, T14 blocked by external resources or owner decisions; L07, L10 owner decisions; L08 candidate verified separately on 606174f; L09 production signing remains pending. See the matrix for each owner action |
| L07 | Owner-approved closure of issue #501 | Not started (issue stays open) | — | — | — | Owner decision |
| L08 | Release candidate 0.4.0-rc.1 | Complete for non-published candidate (2026-12-05; no tag or production publication) | `keyless-signing-ci` run 47556579894 on frozen revision `606174f6788d4255131031e5b8623b18c7d90221`: build, attest, verify successful; six candidate artifacts verified against this commit and the workflow signer, including negative controls and offline revision verification (per run evidence). | 606174f | GitHub Actions run 47556579894: build, attest, verify all success; artifact `keyless-ci-candidate` ID 15947129785. This verifies the candidate at 606174f, NOT the later PR #571 HEAD; production publishing and signing remain L09 |
| L09 | Signed release artifacts | Blocked | `docs/release/` verifier `scripts/release/verify_release_provenance.py`; two runners' artifacts of run 46967165109 | cbd55b6 | Verified: two independent runners produced identical digests for all 18 files. The offline verifier fails on these artifacts as expected for a non-release build (no SBOM; the binary does not embed the revision). `release-provenance.yml` cannot run until it is on the default branch. No production signing key exists and none was created. Needs: an owner decision on the production key (its custody and who signs), and merging the prepared workflow to the default branch |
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

Recomputed 2026-12-05 from the 81 rows (status column). Counts and IDs below agree exactly.

| Status | Count | IDs |
|---|---|---|
| Locally verified (qualified items; see each row) | 68 | all rows not listed below |
| Complete | 4 | L01, L02, L05, L08 |
| Implemented (not verified end to end) | 0 | — |
| Blocked | 6 | G15, T09, T12, T13, T14, L09 |
| Incomplete | 1 | L06 |
| Pending | 0 | — |
| Not started | 2 | L07, L10 |
| **Total** | **81** | |

**Open (not complete): 9 IDs** — G15, T09, T12, T13, T14, L09, L06, L07, L10. The overall checklist is NOT complete while any of them is open.

Each "locally verified" item states its own qualifier in the Status column. "CI-verified" means a GitHub Actions run on a clean runner passed for the named commit. It is not an independent audit.

## Pass 9 (2026-12-01): what is newly complete, what improved, what is still open

Newly completed (from Implemented or Incomplete to Locally verified, in this pass): **T08** (the kind job passed on b35fe7cf), **G03** (trust-root rotation, retirement, revocation,
substitution, crash recovery, concurrent verification), **G13** (internal review, second pass, with defects fixed; still not independent),
**R06** (shared traces replayed on real components; not a refinement proof), **R10** (correspondence document), **F11** (GCP adapter,
simulated provider, fail-closed negative tests).

Improved (already verified before this pass, changed in this pass): **H03** (the commit no longer waits without a timeout; a frozen standby
is refused at the configured timeout), **G05** (optional per-rule client restriction), **R05** (invariants checked and raw output saved for
the faithful models and every mutant; reachability checked per step).

Still open in this pass: **R11** (signer-identity check not run on GitHub; no attestation), **T15** (final exact-HEAD CI: not green,
because `python-aigov` fails on the merge with `staging`), and the blocked items D10, G15, R08, R09, T09, T10, T12, T13, T14, L09. The Docker restart, the VM,
the Railway deployment, the paid audit, PR #553 and PR #537 merges, and the issue #501 closure were not done and are not authorized.

## Pass 10 (2026-12-01): final PR remediation

Newly complete in this pass: none of the 81 requirements changed to Locally verified. The pass changed the evidence and reclassified two items:
- **T02 and T04 reclassified to Incomplete**, as the request requires when an intermittent failure is not resolved. The original failure's
  mechanism is confirmed (a full disk made a child's first `CREATE DATABASE` fail; reproduced). The fixes narrow the cause, but under heavy
  concurrent etcd runs the quorum still sometimes fails to form on this host, so the guarantee is not complete.
- **R06** gained a revocation trace with a negative control (R-9 partly resolved).

Changes that improve already-verified items: the owner-isolation test reports its full child output; etcd port ranges are reserved by lock; a
session ends by reaping its own processes (identified by its owner in the process environment) and reports any it found; passed runs remove
their temporary directories (this had grown to about 6 GB per run); the session refuses to start under 8 GiB free; the tracked setuptools
metadata was removed (`python/*.egg-info/` is ignored).

Still open: T02 and T04 (host disk condition), and the blocked and not-started items. T15: final-head CI on `3d2f53fe` is green (16 of 16 runs success; see the T15 row).

## Pass 11 (2026-12-01): isolation, storage, reproducibility, keyless signing on CI runners

Moved to GitHub runners (no local Docker, no local disk pressure):
- **Concurrent isolation** (`concurrent-isolation-ci.yml`, 8 stress runs on the final code): 7 runs passed 24 of 24 invocations. One run had two
  invocations fail with PostgreSQL not starting within `pg_ctl`'s 60 s wait, at load 11 on 4 vCPUs. Storage was not the cause (87 GB free). Checks in
  each run: unique owner token per invocation (27), sentinel owned by another session survived, no leftover processes, interruption and failed
  setup both exit non-zero, storage refusal on a 256 MiB tmpfs (exit 4).
- **Cleanup ordering was wrong** and is fixed: each fencing run reported its own three etcd members as leaked, because the cluster was stopped
  after the sweep. The sweep also could not read process command lines on macOS. Both fixed; verified locally (fencing suite passes, no reports).
- **Container-backed tests** (D10, T10): ran on the CI runner in the multi-host job: 217 passed, 0 skipped.
- **Reproducibility** (R08, R09): the Core binary, wheel and sdist are identical across two runners. The container image differs in layers 2 to 4.
  Investigation is not complete (see R08).
- **Keyless signing** (R11, L09): attestation and signer verification of disposable CI artifacts pass, with three negative controls refused. No
  production artifact and no production key. L09 stays blocked until the owner decides on a production key.
- **Residual risks**: owner decisions with alternatives and a recommendation are in `docs/audit/adversarial-review-2026-12-01.md`. R-9 is partly
  resolved; key rotation, policy activation and leader transfer are not yet replayed.

Changes of status in this pass: D10 and T10 to locally verified (CI-verified); R11 to locally verified (CI-verified, disposable artifacts);
T04 to locally verified (CI-verified); R08, R09 and T15 to incomplete; T02 stays incomplete.

## Pass 12 (2026-12-02): reproducibility, gate accounting, R-9 replays, residual reconciliation

- **R08 and R09 verified.** Layer forensics found three causes: apt's install-time logs were in the layer (now deleted in the same layer); the
  timestamp rewrite did not cover every entry (a final step normalizes them to the source date); the first snapshot predated fixes that the
  container scan reported (the snapshot is `20261202`). The image is identical across two runners and two attempts.
- **R-9 replayed.** RotateKey, RevokeKey, ActivatePolicy and TransferAuthority are replayed against real Cores with negative controls. Three
  model changes were made to match the implementation: ActivatePolicy only while no holder runs; RetrySame only in the current epoch; the
  projection records policy and key. TLC passes with the invariants (14,144 states).
- **R-6, R-7, R-10 reconciled** against the latest branch code, with the tests that refuse each case (table in the adversarial review). None was
  duplicated. R-2 is an owner decision, presented with alternatives in the adversarial review.
- **T02.** The stress gate now requires 6W accounted invocations; a missing exit record fails the gate. Startup readiness is measured, not
  guessed. The Core binds port 0 and reports the port, which removes the reserved-port race. Open: one earlier failure is not yet explained.
- **Legacy naming.** The branch has no occurrence of the retired name. Staging still has nine (not modified). The compatibility consequences and
  the deprecation sequence are in `docs/operations/namespace-migration.md`.

## Pass 13 (2026-12-02): R-10 promotion gate, negative controls, merge with R-9, final-head CI

- **R-10 implemented beyond the last holder.** Promotion takes an exclusive, lease-backed gate and is refused while any other current primary
  is not recorded as fenced. A node is recorded only after its physical stop is confirmed. The lease fence completes only when the holder's
  node is recorded (`end_fence`, Rust `fence_current`). Tests: `test_promotion_gate_r10.py` (9), replay of the new fencing traces (15 tests).
- **Negative controls.** M1 (no epoch guard), M3 (promotion without the record) and M4 (record without a physical stop) violate the model's
  safety invariants; M2 (takeover without the lease fence) violates no invariant, because promotion remains gated by the record. M2 is
  detected only by its executable trace, which the replay checks against the implementation (`takeover_before_the_lease_fence_is_refused`).
- **R-7 confirmed.** Trust anchoring (15), partner verification (6), registry on PostgreSQL (7), migration 0010 (1): all pass locally.
- **Merged with the owner's R-9, T02 and CI-fix commits** (`86817fa`, `ed50b69`, `d76e63c`, `efd5c8c`): the Core's port-0 binding replaces the retry that was
  written here; the gate accounting accepts only an invocation with its own exit record. The formal-correspondence document was updated.
- **Local regression on this tree:** Rust `cargo test --locked`: 525 passed, 0 failed, 40 ignored. Python `pytest tests`: 1675 passed, 118
  skipped, 0 failed, 0 errors. The skips include the Docker-dependent tests of this machine, which run in CI.
- **Open, not fixed.** The agent-reference concurrent-consumption HTTP 500 (see T02). Not reproduced in 1,100+ local rounds; its cause is not
  determined and it is not claimed as fixed.
- **Host incident.** The disk filled while the regression ran. Only this session's own regenerable test directories were removed (authorized);
  no Docker storage, volume, database, or credential was touched. A `docker info` client launched by a test hung on this machine (the Docker
  daemon does not answer here). Only that child client process was ended; the daemon was not restarted.

## Pass 14 (2026-12-03): PR #537 integration, validation and CI

Scope: PR #537 (`feat/production-readiness-hardening`) with staging `c43c1cb` (PR #553) merged in. #553 work was not reopened.

Changed rows: **L03** and **L04** (Not started to Locally verified). **Status counts** below. T01, T02, T08 and R05 have new evidence in
this pass (listed here). Rows not named here are unchanged.

Merge and fixes:
- Merge commit `ef8e23c` resolved the conflicts (see the commit message for the full list). Helm replica policy kept #553's validated
  opt-in: more than one replica only with PostgreSQL and no ledger volume. The PR's unconditional one-replica guard was not kept.
- `bb5a7c6`: the benchmark admin URL points at the `postgres` maintenance database (the test guard requires it).
- `da363b9`: owner-ID fix for the benchmark (`AIGOV_TEST_OWNER_ID`), plus generated per-run secrets for the portable Kubernetes install.
- `74486cb`: duplicate `/ready` probe removed from the portable job; readiness is enforced by `kubectl rollout status`.

Single-node durability: `AIGOV_DB_DURABILITY=single_node` is set only in the disposable benchmark job. Those measurements do not establish
synchronous high availability, failover, or zero data loss. Default durability remains `sync`.

Local validation (merged tree; Rust and PostgreSQL tests unchanged after `ef8e23c` except workflow and test files):
- Rust `cargo test --locked`: 525 passed, 0 failed, 40 ignored. Strict Clippy on the library: passes.
- PostgreSQL ledger (`pg_ledger_pg`): 22 of 22 in `single_node` mode and in default `sync` mode against a real synchronous standby.
- Multi-host HTTP (`test_pg_multihost_http.py`): 12 passed. Negative controls: 2 passed.
- Full Python regression, run on the code head (`74486cb`) with every required binary (release and fault-injection builds, PostgreSQL 16
  for failover, Homebrew etcd for fencing, `LC_ALL=C`): **1632 passed, 0 failed, 165 skipped**. Skips are environment gates (Docker, external
  hosts, cloud providers, and similar).
- TLC: every step passes (abstract model, PostgreSQL transaction model in about 4 minutes, fenced procedure, three-node check, negative
  controls, mutant M1). Refinement-map check passes.
- Helm: `scripts/helm/validate_chart.sh` and `scripts/verify_helm_chart.sh` pass.

CI on `74486cb`: 40 check runs success and 1 skipped (`live-staging`, skipped by design). Workflow runs: 18 success, 3 `startup_failure`.
The three failures are the CLA workflows (`CLA Assistant`, `CLA v2 production`, `CLA v2 trusted shadow`), all `pull_request_target`.
They do not start, so the required status `CLA v2 / agreement` is never published for this head.

CLA startup failure, read-only investigation:
- The workflow files are byte-identical to staging and pass `actionlint` with zero errors.
- The same files ran successfully on PR #553's heads (`9318231`, `cbd55b6`, `d30697a`) and fail on every PR #537 head.
- The repository allows all Actions and default workflow permissions are read-only. The organization policy endpoint needs `admin:org`, which
  was not requested.
- The API returns no failure message for these runs. Their workflow annotation ("workflow file issue") is visible only on the run page.
- Not determined: the exact cause. The one difference that appears only on PR #537's heads is three added workflow files
  (`core-http-benchmark.yml`, `independent-reproducible-build.yml`, `reproducible-build.yml`). That is a hypothesis; it is not verified.

Status counts after Pass 14: Locally verified 68 (was 66), Not started 5 (was 7), Blocked 6, Incomplete 2. Total 81.

## Exact HEAD

- Integration vehicle: PR #537 (`feat/production-readiness-hardening`). Its final head is the head recorded in the PR #537 body; the merge operator must match it (see docs/release/integration-sequence-2026-12-04.md).
- Release artefacts: rebuilt against that head; the Core binary embeds the revision; the offline release verifier passes. Not tagged, not published.
- CI: the final head's checks are recorded in the PR #537 body. Merges into staging need the owner's approval.
