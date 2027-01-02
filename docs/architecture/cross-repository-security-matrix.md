# Cross-repository security matrix

Core `0cc5253f` (validated) and Compliance Engine `7e25393f` (validated against that Core). Every result below is taken from a log kept
in the validation scratchpad; the log file name and exit code are given. A row marked OPEN is not met and is not claimed as met.

Logs: `core-default-5b96bd64.log` (Core default regression), `core-optin-5b96bd64.log` (Core opt-in), `two-volume-5b96bd64.log`
(two-volume rollback), `ce-regression-7-core5b96bd64.log` (engine full regression against that Core), `py-vectors-5b96.log` (Python
vectors).

| # | Invariant | Where it is checked | Result |
|---|---|---|---|
| 1 | Identity assertion verifies (signature, domain, audience, TTL, skew, strict timestamps) | Core unit and vector tests (default suite); Python reference (`py-vectors-5b96.log`: 69 passed); engine `approval_identity_http` 21/21 | PASS |
| 2 | Identity-gateway signing seed is read only by the gateway route of the engine | grep of both repositories: the only reader is `hybrid_promotion_http.rs` | PASS (static) |
| 3 | The SDK never signs an identity assertion | `aigov_py/identity_assertion.py` is verify-only (no signing function) | PASS (static) |
| 4 | Generic evidence never establishes a human approval (Decision B) | Core `oidc_gate_http` (default); Core `tb_http_verdict` (opt-in); engine `core_principal_roles_http`, `core_promotion_gate_http` | PASS |
| 5 | An approval is recorded only through the lifecycle, by the tenant's own approver credential | engine `approval_identity_db` 13/13, `approval_identity_http` 21/21, `approval_lifecycle_http` 5/5 | PASS |
| 6 | An approval is single-use, under concurrency, and an identical repeat is a replay | Core `authorization_pg` (opt-in, 14 with the revocation tests); engine lifecycle and concurrency tests | PASS |
| 7 | A revocation before consumption authorizes nothing; after consumption it is refused; ordering is under the head lock | Core `authorization_pg` (opt-in) | PASS |
| 8 | Revocation evidence is recorded exactly once after a crash, under concurrent retries and duplicate delivery; tenants are isolated | Core `authorization_pg`: `a_revocation_whose_evidence_was_lost…`, `concurrent_reconcilers…`, `duplicate_delivery…`, `reconciliation_writes…` | PASS |
| 9 | A legacy consequential call or promotion is refused: filesystem (`HYBRID_REQUIRES_POSTGRES`); PostgreSQL (`LEGACY_AUTHORIZATION_RETIRED`) | Core `approval_before_authorization` (default); engine `legacy_retired_pg` | PASS |
| 10 | Only the executor may perform a consequential operation; roles are separated | Core principals unit tests (default); engine `core_principal_roles_http` | PASS |
| 11 | Caller-supplied authenticated fields are refused, never stamped | engine `core_principal_roles_http` (`RESERVED_FIELD`) | PASS |
| 12 | Argument binding is identical in Rust and Python (shared vectors) | Core argument-binding vector test (default); Python (`py-vectors-5b96.log`) | PASS |
| 13 | Engine and Core stay consistent when one side's persistence fails: Core records, engine write fails → retry converges; Core unreachable → nothing changes, retry decides once | engine `approval_consistency_pg` 2/2; Core revocation outbox tests | PASS |
| 14 | A tenant cannot decide with another tenant's credential, or record an approval for another tenant | engine `approval_identity_db` (`CORE_TENANT_MISMATCH`, tenant mismatch refused before Core) | PASS |
| 15 | Executor credential provisioning fails closed when missing or mis-scoped | engine `core_promotion_gate_http` (`CORE_UNAVAILABLE`); `docs/operations/executor-provisioning.md` | PASS |
| 16 | Historical evidence remains readable and verifiable; it never authorizes a new operation | Core default suite (export, replay, bundle, verification tests); approval records are read-only history | PASS (see note) |
| 17 | Two-volume rollback is refused and recovers from the anchor | `two-volume-5b96bd64.log`: `two-volume-rollback: OK` | PASS |
| 18 | The signed policy's approver allowlist governs the approval lifecycle route (POST /v1/approvals) | engine `approval_allowlist_pg` (positive and negative) against a real Core under an enforcing development policy: a verified human not on the allowlist is refused `APPROVER_NOT_ALLOWLISTED`, nothing is recorded, the request stays open; the allowlisted human's approval is recorded once and decides the request | PASS |
| 19 | Consumers of the approval and authorization contract. (a) Supported consumers are migrated to the gateway boundary: the trusted SDK lifecycle (`aigov_py.trusted`, with the approval through the gateway and the hybrid authorization), the smolagents adapter (its write path goes through the trusted authorizer and the approval artifact), and the model-promotion quickstart. (b) Historical consumers are explicitly retired, not migrated: the CLI commands `run demo`, `run demo-deterministic` and `demo-golden-path`, the example demos listed in `python/tests/test_retired_consumers.py`, and the MCP governed write, which is refused. A retired consumer runs no obsolete path. Production gateway integration is NOT claimed: the gateways used are test and demonstration stand-ins. | Consumer evidence: `test_retired_consumers.py` 16 passed (each retired consumer stops at its guard; a new unlisted submitter fails); `test_demo_deterministic.py` (retired commands refuse, send nothing, run no demo code); trusted lifecycle `test_trusted_core_e2e.py` 7/7 against a real Core on PostgreSQL; quickstart `quickstart.sh` exit 0, 4/4. Core-side rows 2 to 5 and 9 to 11 apply to these consumers. | PASS (consumer side). Matrix closure: see the closure report |

Note on 16: the historical verification code paths were preserved and are exercised by the default suite. The matrix does not claim that
archival bundles created under the earlier contract were re-verified against the new contract.

## Ignored and opt-in accounting (Core `5b96bd64`)

- 75 tests are ignored by default: the opt-in PostgreSQL suites and the two-volume rollback. `core-optin-5b96bd64.log`: 74 passed.
- The one failing opt-in test, `rollback_across_two_volumes_is_refused_and_recovers_from_the_anchor`, needs the volume variables that
  `scripts/two_volume_rollback.sh` provides; the script run on the same head passes (`two-volume-5b96bd64.log`).
- No ignored test is counted as passing without its log.

## Result

Rows 1–19 PASS on the validated commits (row 19 on its consumer side, see its evidence). The separation is not closed: the closure report lists the open conditions (W4, W7, W8, and the engine's regression prerequisites).
