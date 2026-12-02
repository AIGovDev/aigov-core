# Internal adversarial review, second pass (2026-12-01)

Scope: every path by which an execution authorization is issued, returned, checked or acted on, and every trust boundary that decides one
of those steps. This is an internal review by the author of the code. It is **not** an independent audit (checklist G15), and it does not
replace one. It supplements the first pass (`adversarial-review-2026-11-30.md`), whose findings A1 to A7 still stand.

Method: enumerate paths and boundaries from the route table and the modules that make trust decisions; read each decision; write a test
that asserts the refusal the design requires; run the test; fix any confirmed defect; keep the test as a negative control.

## Paths and boundaries

| # | Path or boundary | Location | Tests (negative controls) |
|---|---|---|---|
| P1 | Consequential `POST /evidence`, fresh issuance | `rust/src/aigov_api.rs`, `pg_ledger.rs` | first-pass tests; `python/tests/test_adversarial_http_dpv.py` (agent without credential refused, nothing written) |
| P2 | Duplicate `POST /evidence` | `duplicate_response` | first-pass tests (retry with other principal or tenant discloses nothing) |
| P3 | Execution status `GET .../status` | `get_execution_authorization_status` | first-pass stale-epoch test; HTTP suite (no credential refused) |
| P4 | Executor acceptance | `python/aigov_py/fencing_authority.py` `authorization_accepted` | `python/tests/test_adversarial_review_dpv.py` (executor and registry cases); **defect A9 found and fixed** |
| P5 | Target mutation | `python/aigov_py/fenced_target.py` | first-pass tests (`test_fenced_target_dpv.py`) |
| P6 | Read endpoints: bundle, bundle hash, compliance summary, export, verify | `aigov_api.rs` | `test_adversarial_http_dpv.py`: 6 endpoints refused without credentials, 2 refused with an unknown credential, cross-tenant read refused |
| P7 | OIDC verification (Core) | `rust/src/oidc.rs` | 31 unit tests (`cargo test --lib oidc`), including the new client restriction test; `test_oidc_distributed_dpv.py` (6) |
| P8 | Human and workload principal mapping | `oidc.rs` (`rules`) | workload impersonation and removed principal tests; **ambiguity A8 recorded; optional restriction added** |
| P9 | Key registry writes | `python/aigov_py/trusted/keys.py` `_submit`, `_transition` | `test_adversarial_review_dpv.py`: identity pattern, operator installing operator, revoked operator, stale version, replayed nonce |
| P10 | Trust file (pinned roots) | `keys.py` `TrustConfig` | `test_adversarial_review_dpv.py`: world-readable file refused; no current root refused; `test_trust_root_rotation_dpv.py` (10) |
| P11 | Public diagnostics: `/health`, `/status`, `/ready`, `/`, `/metrics` | `runtime_diagnostics.rs` | `test_adversarial_http_dpv.py`: no seed, no API key, no database password in any public response |
| P12 | Fencing authority (etcd) client | `rust/src/fencing.rs` | `test_fencing_core_dpv.py` (7); **availability defect A10 found and fixed** (see below) |
| P13 | Failover: promotion and rejoin | `python/aigov_py/failover.py` | `test_failover_*_dpv.py`, `test_infra_fencing_dpv.py`, `test_asymmetric_partition_dpv.py` (first pass); **defect A11 found by the trace replay and fixed** (`test_a_rejoin_of_a_running_primary_is_refused_and_changes_nothing`) |
| P14 | Infrastructure fencing | `infra_fencing.py`, `fencing_gcp.py` | `test_infra_fencing_dpv.py`, `test_fencing_gcp_adapter_dpv.py` (see R6 below) |
| P15 | Release signing | `scripts/release/release_signing.py` | `test_release_signing_dpv.py` (first pass); production-key path refused by file name |
| P16 | SDK installed wheel | `scripts/sdk/downstream_check.py` | G08 evidence (three Python versions) |
| P17 | Acknowledgement barrier on a consequential write (H01 to H03) | `rust/src/pg_ledger.rs` (`append_stamped`, `confirm_standby_flush`) | `test_shared_traces_wal_dpv.py` (three faithful scenarios and a release-without-flush mutant); **defect A12 found by the replay and fixed** |
| P18 | Model-driven traces through the Core and the fenced target | `python/tests/shared_trace_replay.py`, `test_shared_traces_*` | Each trace step's real outcome and real state are compared with the model. Mutant detection is required at the exact step |

## Defects found in this pass

**A9. The executor's acceptance rule admitted a boolean epoch. Severity: low (not exploitable here), fixed.**
`authorization_accepted` tested `isinstance(epoch, int)`. In Python `bool` is a subclass of `int`, so a payload with `fencing_epoch: true`
was accepted while the current epoch was 1. The signature check runs first, so the Core never signs such a payload and an outside party
cannot produce one. The rule itself was still wrong. Fixed: the epoch must be a plain `int` (`type(epoch) is int`) and at least 1.
Negative control: `test_a_boolean_epoch_is_not_an_epoch` failed before the fix and passes after it.

**A10. The fencing client's retry budget was shorter than an etcd leader election. Severity: medium (availability, fail-closed), fixed.**
Found by the full regression, not by reading. The budget was TTL/2. After a leader is killed, the survivors serve a read after 1.1 to
1.6 s (measured, five trials). At TTL 3 s the budget of 1.5 s refused issuance in about half of isolated runs. Refusal is fail-closed, so no
unsafe authorization was issued, but the claim that one member down keeps authority was false. Fixed: budget is 2/3 of TTL. The member-down
test then passed in six of six isolated runs. The sample is small.

**A11. The rejoin procedure wrote into a running primary's data directory before refusing. Severity: high (a latent role change), fixed.**
`rejoin_as_standby` appended the replication settings to `postgresql.auto.conf` and created `standby.signal` before `pg_ctl start`, which
then failed on the running server. A refused rejoin must not change the data directory: after the next restart the live primary would start
as a standby. Found by the shared-trace replay (`Rejoin(n2)` on a primary the model says is not fenced). Fixed: the procedure refuses before
any write when the former primary's postmaster is alive (`_postmaster_alive`). Negative control: the regression test fails on the previous
code (`pg_ctl start` is attempted on the running server, after the write).

**A12. The synchronous commit of a consequential write had no timeout. Severity: high (liveness of a consequential path), fixed.**
With the standby frozen, the append transaction's commit waited inside PostgreSQL. `statement_timeout` did not interrupt that wait (measured:
still blocked after 40 s). The barrier's timeout, `AIGOV_DB_CONFIRM_TIMEOUT_MS`, runs after the commit, so it never ran. The request stayed
open until the standby resumed (measured: 200 after 20 s). Safety was not affected: nothing was disclosed before the flush. The model's
refusal (`Timeout`) could not happen. Fixed: in Sync mode the append transaction commits with `synchronous_commit = local`; the bounded
barrier is the only standby wait, and the disclosure rule is unchanged. Measured after the fix: DURABILITY_NOT_CONFIRMED at 8.0 s, with no
disclosure. Negative control: the WAL trace "refused while the standby is frozen" fails on the previous code (HTTP 408, not the barrier's refusal).

## Ambiguities decided and recorded

**A8. A human rule accepts a token issued to any client of the issuer.** The rule matches `sub` and excludes tokens issued to a configured
workload client. A token from an unrelated client (a front end, for example) whose subject is the approver maps to the approver. This is
deliberate: the issuer decides who signs in, and a user may legitimately use several front ends. Operators who want a stricter rule can now
set `client` on the rule; a token from any other client is then refused (`UnmappedIdentity`, unit test
`a_human_rule_with_a_client_accepts_only_that_client`). **The default is unchanged.** The distributed OIDC evidence does not exercise the
restriction; it is covered by the unit test only.

## Residual risks (carried forward and new)

- **R-1 (first pass).** External side effects outside a fenced target: the epoch check and the side effect are two steps. Not closed.
- **R-2 (first pass).** The executor is a Python reference, not a deployed, hardened service.
- **R-3 (first pass).** Physical fencing is local for the reference fencer. The GCP adapter is verified against a simulated client only.
- **R-4 (first pass, partly closed).** OIDC is now covered beyond the single gate test (distributed suite and unit tests). The Helm chart
  refuses unsupported configurations at render time, and the kind job checks the running release (CI). The container image's runtime
  configuration is not reviewed in this pass.
- **R-5 (first pass).** Single author. Every finding in both passes was found by the author.
- **R-6 (new).** The issuer is trusted by configuration. A compromised issuer that signs for an approver's subject is accepted. No control in
  this code detects that. The mitigation is the rule's `client` restriction plus issuer governance, outside this repository.
- **R-7 (new).** The trust file's contents are trusted. Lowering or raising a retirement cutoff in that file is a deployment action; the
  registry cannot detect it. The file's permissions are checked (`0600`), not its provenance.
- **R-8 (new).** Historical signatures from a retired root remain valid for history up to the cutoff. This is intended and tested.
- **R-9 (new).** The approval-ledger and fencing traces replay one Core and one standby pair. Policy activation, key rotation, key and
  approval revocation, and leader transfer in the ledger model are not replayed (see `docs/architecture/formal-correspondence.md`).
- **R-10 (new).** `Acquire` in the implementation does not itself require the former holder to be physically fenced. The model's guard
  (`RequireFence`) is enforced by the procedure's order (revoke, fence, promote), not by the authority. An operator who revokes the lease
  without fencing, and then starts a Core on a writable standby, is not refused by the authority. Recorded as a procedural guard, not
  a mechanical one.

## Classification of the residual risks (pass 10, 2026-12-01)

Each residual is classified by what is needed to close it. "Resolved locally" means a test or code change in this repository closes it.
Nothing here claims production-grade STONITH or a full refinement proof.

| ID | Residual | Classification | Status and evidence |
|---|---|---|---|
| R-1 | External side effects outside a fenced target can happen between the epoch check and the effect | External infrastructure | Strict mode refuses targets without atomic epoch enforcement. Closing it needs the external system to enforce epochs. Not closable here |
| R-2 | The executor is a Python reference, not a deployed, hardened service | Owner decision | The deployment architecture is a decision. Its reference behavior is tested (executor acceptance, fenced target, downstream check on three Python versions) |
| R-3 | Physical fencing is local; a provider integration is not validated | External infrastructure | The GCP adapter is fail-closed and tested against a simulated client (16 tests). Live validation needs an approved project, instance and service account. Not run |
| R-4 | OIDC, Helm and container configuration not reviewed | Resolved locally (OIDC, chart); external (image provenance) | OIDC: distributed suite, unit tests and the client restriction. Chart: render refusals and a kind rollout (CI, `b35fe7cf`). Container image provenance depends on R-11 (keyless attestation, not run) |
| R-5 | Single author; no independent review | External (G15) | An independent audit is a paid engagement the owner has not authorized. Not commissioned |
| R-6 | The issuer is trusted by configuration | Owner decision | A compromised issuer that signs for an approver is accepted. The mitigation is the optional per-rule client restriction (tested) plus issuer governance outside this repository |
| R-7 | The trust file's contents are trusted; a cutoff changed out of band is not detected | Owner decision | Changing a cutoff is a deployment act. Detecting it needs an operator-approved trust-file digest in the anchor. Recommended, not implemented |
| R-8 | Historical signatures of a retired root remain valid up to its cutoff | Accepted by design | Tested: history accepted, later signatures refused |
| R-9 | Some ledger model actions are not replayed (policy activation, key rotation, leader transfer) | Partially resolved locally; remainder not done in this pass | Approval revocation is now replayed with a negative control. Key rotation, policy activation and leader transfer remain unreplayed. They are locally executable and are recorded as remaining work |
| R-10 | `Acquire` does not itself require the former holder to be physically fenced | Owner decision (design) | The fence order is a procedure guarantee. A mechanical guarantee needs the authority to receive a fence confirmation, which is a design change. Not implemented |

## Owner decisions (pass 11): alternatives, consequences, recommendation

These items need a decision by the owner. The code does not decide them, and no option here has been implemented.

**R-6 (the issuer is trusted by configuration).**
- A. Keep trusting the issuer, and require the per-rule `client` restriction for every human rule. Consequence: operators must name the client IDs; a token from an unlisted front end is refused. Supported today, tested in unit tests.
- B. Also require an authentication-strength claim (MFA) in approver tokens. Consequence: depends on the identity provider emitting that claim; not verified against any real provider.
- **Recommended:** A now, as a deployment requirement; B when the production identity provider is chosen.

**R-7 (the trust file's contents are trusted; an out-of-band cutoff change is not detected).**
- A. Pin a digest of the trust file in the signed anchor, and verify it on load. Consequence: an authorized file change requires re-anchoring, which makes out-of-band edits visible. Small change, follows the existing anchor pattern.
- B. Keep the file permission check and change review as the only control. Consequence: nothing in code detects a change.
- **Recommended:** A. It is local and testable; it needs no external system.

**R-10 (`Acquire` does not itself require the former holder to be fenced).**
- A. Keep the procedural order (revoke, fence, promote). Consequence: correctness depends on operators following the runbook.
- B. Make the authority refuse `Acquire` until a fence record for the previous epoch exists. Consequence: a design change in `rust/src/fencing.rs` and the fencer; it makes the implementation match the `RequireFence` guard that `FencedAuthority.tla` already checks. The model must be re-run after the change.
- **Recommended:** B before any production use. A is acceptable for the reference deployment only.

**R-2 (the executor is a Python reference, not a deployed service).**
- A. Keep the reference executor, labelled as reference in the release notes. Consequence: no production executor exists.
- B. Build and harden a separate executor service. Consequence: new architecture, out of scope for this PR.
- **Recommended:** A for this PR; B is a separate project.

**Retired namespace in `staging` (cross-cutting, not an adversarial residual).** The branch has no occurrence of the retired token. `staging` still has nine files, and seven of them are functional rather than descriptive: the legacy second console entry point in `python/pyproject.toml` and the test that asserts it, legacy environment variables read by `research/lesswrong-control`, legacy MCP tool names in `docs/integrations/smolagents-mcp.md`, and a database table name in `docs/architecture/multi-host-core.md`. Two more are reports that describe the migration. The exact strings are in `staging` (`git grep -i` for the retired token).
- A. Remove the legacy entry point on `staging`, as this branch did. Consequence: users of the published legacy command break unless a deprecation window is given. `docs/cli-migration.md` describes that command as supported.
- B. Keep the legacy entry point under a narrow allowlist in the branding test (one entry-point line and the compatibility documents). Consequence: the token remains in the repository in those lines.
- C. Publish the legacy entry point from a separate compatibility package outside this repository. Consequence: a second package to maintain.
- **Recommended:** B now, and A after the owner has set a deprecation date. A minimal text-only correction on `staging` is not safe to make without this decision, because each functional occurrence changes behavior.

## Reconciled status of the residual risks (pass 12, 2026-12-02)

This section replaces the owner-decision recommendations for R-6, R-7 and R-10 where the implementation now exists on the branch. Each row
names the code, the tests that exercise the refusal, and what remains open. Nothing here is a complete refinement proof.

| ID | Status | Mechanism on the branch | Tests (negative cases) | Still open |
|---|---|---|---|---|
| R-6 (issuer trusted by configuration) | Mechanically resolved for the configuration; issuer governance remains external | `rust/src/oidc.rs`: outside dev, every human rule must name a client (commit `6f5aadae`) | `a_human_rule_without_a_client_is_refused_in_staging_and_production`, `a_human_rule_with_a_client_accepts_only_that_client`, `human_subject_with_workload_client_id_and_benign_azp_is_refused` (35 OIDC unit tests pass) | Whether the identity provider authenticates the person (external). An MFA claim is not checked |
| R-7 (trust file contents trusted) | Mechanically resolved: the trust version and digest are anchored | `rust/src/key_registry.rs` `check_trust_binding`: a trust file whose version is below the anchor, or whose digest differs, is refused; an unanchored version is refused | `python/tests/test_trust_anchoring.py` (`trust_rollback`, `trust_unanchored`, substitution), `test_trust_root_rotation_dpv.py` (cutoff lowered, root removed) | Who may approve a re-anchoring (a process decision for the owner) |
| R-10 (Acquire does not require the former holder fenced) | Mechanically resolved: a fence record gates the acquisition | `python/aigov_py/fencing_authority.py` and `rust/src/fencing.rs`: the record must be `fenced`; `fence_required` otherwise; compare-and-set on the record | `test_fence_record_r10.py`: acquisition refused before the record is initialized; a revoked lease alone does not allow a takeover; a fence that races an acquisition has exactly one winner; an interrupted fence refuses until it completes; quorum loss during a fence fails closed | The ApprovalLedger model's `TransferAuthority` has no fencing precondition; the replay performs the fence as part of the step, and a takeover without it is refused by the implementation (test `a_takeover_without_fencing_the_former_holder_is_refused_by_the_implementation`) |
| R-9 (ledger actions not replayed) | Four actions replayed; key rotation, key revocation, policy activation and transfer now run against real Cores | `python/tests/test_shared_traces_approval_dpv.py`: RotateKey and RevokeKey are signed registry events read by the Core at each signature; ActivatePolicy is a signed bundle the Core starts under; TransferAuthority fences and starts the next Core | Seven faithful traces; negative controls: without the revocation the same key authorizes; a takeover without fencing is refused. Model changes made to match the implementation: ActivatePolicy only while no holder runs, RetrySame only in the current epoch | Not a refinement proof. Registry re-registration of a retired key (the model allows rotating back to it) is not replayed; the registry's behaviour there is not verified |
| R-2 (executor is a Python reference) | Decided 2026-12-02: reference retained with stated limitations; production targets must fence atomically | `python/aigov_py/fencing_authority.py` executor acceptance; `fenced_target.py` strict-mode refusal of non-atomic targets | `test_fenced_target_dpv.py` (strict-mode refusal), `test_adversarial_review_dpv.py` | A hardened, separately deployed executor is out of scope for this pull request |

### R-2: decided (2026-12-02): reference executor retained, production targets must fence atomically

**Decision.** The Python executor stays in this pull request as a reference implementation, with the limitations below stated wherever it is
described. No new executor service is introduced. Any production target must enforce the fencing epoch atomically on its own side.

**Mechanism on the branch.**
- The executor (`python/aigov_py/fencing_authority.py`, `authorization_accepted`) accepts an authorization only if its signature verifies with
  the executor's pinned key, its `fencing_epoch` equals the current quorum epoch, and the quorum answers.
- The fenced target (`python/aigov_py/fenced_target.py`, reference PostgreSQL target) checks the epoch, the single use, and the mutation in one
  transaction after a row lock.
- A target that declares `atomic_fencing = False` is refused by `execute` in strict mode (the default). Test:
  `test_an_unsupported_target_is_refused_in_strict_mode` (`python/tests/test_fenced_target_dpv.py`).

**Reference-only limitations (not production claims).**
1. The executor is a Python process that runs with the deployment's trust. Whoever can replace or patch it can bypass the check. It is not
   hardened, not isolated, and not separately deployed.
2. The epoch check in the executor happens before the call to the target. Between the check and the target's write, an epoch change is only
   caught by the target. Only a target that checks the epoch atomically closes that window.
3. The reference target is PostgreSQL in one database. A target that is not PostgreSQL, or that is not in the same transaction boundary as the
   mutation, is not covered by the reference.
4. Physical fencing of an external system (external side effects) is not covered (R-1).

**Supported production targets.** Only targets that enforce `epoch >= accepted epoch` in the same atomic write as the mutation. Today that is
the reference PostgreSQL target, and only when deployed as the reference describes. Any other target is unsupported until it passes the same
tests (stale epoch refused, concurrent writes serialized, single use under concurrency).

**Acceptance.** The strict-mode refusal test above, and the fenced-target suite (`test_fenced_target_dpv.py`), pass in CI.


## Evidence

Tests named above, in `python/tests/` and `rust/src/oidc.rs`. Regression results for the head of this pass are in the consolidated report
(eighth pass) and in the checklist's "Exact HEAD" section.
