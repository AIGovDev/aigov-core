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
| P4 | Executor acceptance | `python/aigov_py/fencing_authority.py` `authorization_accepted` | `python/tests/test_adversarial_review_dpv.py` (11 tests); **defect A9 found and fixed** |
| P5 | Target mutation | `python/aigov_py/fenced_target.py` | first-pass tests (`test_fenced_target_dpv.py`) |
| P6 | Read endpoints: bundle, bundle hash, compliance summary, export, verify | `aigov_api.rs` | `test_adversarial_http_dpv.py`: 6 endpoints refused without credentials, 2 refused with an unknown credential, cross-tenant read refused |
| P7 | OIDC verification (Core) | `rust/src/oidc.rs` | 31 unit tests (`cargo test --lib oidc`), including the new client restriction test; `test_oidc_distributed_dpv.py` (6) |
| P8 | Human and workload principal mapping | `oidc.rs` (`rules`) | workload impersonation and removed principal tests; **ambiguity A8 recorded; optional restriction added** |
| P9 | Key registry writes | `python/aigov_py/trusted/keys.py` `_submit`, `_transition` | `test_adversarial_review_dpv.py`: identity pattern, operator installing operator, revoked operator, stale version, replayed nonce |
| P10 | Trust file (pinned roots) | `keys.py` `TrustConfig` | `test_adversarial_review_dpv.py`: world-readable file refused; no current root refused; `test_trust_root_rotation_dpv.py` (10) |
| P11 | Public diagnostics: `/health`, `/status`, `/ready`, `/`, `/metrics` | `runtime_diagnostics.rs` | `test_adversarial_http_dpv.py`: no seed, no API key, no database password in any public response |
| P12 | Fencing authority (etcd) client | `rust/src/fencing.rs` | `test_fencing_core_dpv.py` (7); **availability defect A10 found and fixed** (see below) |
| P13 | Failover: promotion and rejoin | `python/aigov_py/failover.py` | `test_failover_*_dpv.py`, `test_infra_fencing_dpv.py`, `test_asymmetric_partition_dpv.py` (first pass) |
| P14 | Infrastructure fencing | `infra_fencing.py`, `fencing_gcp.py` | `test_infra_fencing_dpv.py`, `test_fencing_gcp_adapter_dpv.py` (see R6 below) |
| P15 | Release signing | `scripts/release/release_signing.py` | `test_release_signing_dpv.py` (first pass); production-key path refused by file name |
| P16 | SDK installed wheel | `scripts/sdk/downstream_check.py` | G08 evidence (three Python versions) |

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
- **R-4 (first pass, partly closed).** OIDC is now covered beyond the single gate test (distributed suite and unit tests). The Helm and
  container configuration are not reviewed in this pass.
- **R-5 (first pass).** Single author. Every finding in both passes was found by the author.
- **R6 (new).** The issuer is trusted by configuration. A compromised issuer that signs for an approver's subject is accepted. No control in
  this code detects that. The mitigation is the rule's `client` restriction plus issuer governance, outside this repository.
- **R7 (new).** The trust file's contents are trusted. Lowering or raising a retirement cutoff in that file is a deployment action; the
  registry cannot detect it. The file's permissions are checked (`0600`), not its provenance.
- **R8 (new).** Historical signatures from a retired root remain valid for history up to the cutoff. This is intended and tested.

## Evidence

Tests named above, in `python/tests/` and `rust/src/oidc.rs`. Regression results for the head of this pass are in the consolidated report
(eighth pass) and in the checklist's "Exact HEAD" section.
