# Adversarial review of consequential authorization and execution paths (2026-11-30)

Scope: every path by which an execution authorization is issued, returned, checked, or acted on, in PR #553 at the head of this commit.
Method: code reading of each path, followed by targeted tests for each finding. The review is internal and was done by the same author as
the code. It is not an external audit (checklist item G15) and does not replace one.

## Paths enumerated

| # | Path | Location | Consequence |
|---|---|---|---|
| P1 | Consequential `POST /evidence`: fresh issuance | `aigov_api.rs` `post_evidence`, `pg_ledger::append_stamped`, `sign_planned_at` | Signs an authorization. Epoch read before any record is written; durability guard and acknowledgement barrier before disclosure |
| P2 | Duplicate `POST /evidence`: retry | `aigov_api.rs` `duplicate_response` | Returns a stored authorization. Gated on: tenant, request digest, principal, unexpired, approval not revoked, key not revoked, **epoch current**, barrier |
| P3 | Execution status `GET /execution-authorizations/{run}/{id}/status` | `aigov_api.rs` `get_execution_authorization_status` | Executor-only. Returns a state, not the authorization. Checks tenant and role |
| P4 | Executor acceptance (reference) | `python/aigov_py/fencing_authority.py` `authorization_accepted` | Signature with pinned key, epoch present, epoch current; quorum failure raises |
| P5 | Target mutation (reference) | `python/aigov_py/fenced_target.py` `apply_mutation`, `execute` | Epoch check, single-use record, and mutation in one transaction; strict mode refuses unsupported targets |
| P6 | Read endpoints (bundles, exports, compliance) | `aigov_api.rs` | Checked: none returns `issued_authorizations` or the authorization payload |

## Findings

**A1. Status endpoint did not check the fencing epoch (P3). Severity: high. Fixed.**
An executor that relied on the status endpoint alone would have reported a stale-epoch authorization as `authorized`. The status now
reports `epoch_stale` when the stored epoch is not the current authority epoch, and reports `AUTHORITY_UNCONFIRMED` (refusal, no state) when
the quorum cannot answer. Test: `test_the_status_endpoint_reports_a_stale_epoch_after_a_transfer` (passes).

**A2. Fencing client request timeout was longer than the lease TTL (P1 and the keepalive). Severity: high. Fixed.**
With a per-request timeout of 3 s and a TTL of 3 s, a partial partition (two of three links with dead replies) let the keepalive arrive after
etcd had expired the lease. The authority was lost although a quorum was reachable. The request timeout is now TTL/4 (minimum 200 ms).
Test: `test_a_minority_of_cut_links_does_not_stop_a_core_that_still_reaches_the_quorum` (passes at TTL 6 s).

**A3. The shorter timeout exposed an election-window refusal. Severity: medium. Fixed.**
After a member failed, the surviving members answered "unavailable" for the length of the election, and a single pass over the endpoints
refused issuance. The client now retries across the members within 2/3 of the TTL. A real outage still refuses before the lease expires.
Test: `test_one_coordinator_member_down_keeps_authority_and_epoch`. In the eighth pass this test failed in about half of isolated runs at the
earlier budget of TTL/2: the measured election window was 1.1 to 1.6 s and the budget was 1.5 s at TTL 3 s. The budget was raised to 2/3 of the
TTL, and the test is re-run to show the change (see the eighth-pass section of the consolidated report). The earlier note "passes" was based on
a single run and was not a reliability measurement.

**A4. Production-looking key guard was defeated by the directory name (signing tooling). Severity: medium. Fixed.**
The guard exempted any path containing "test", and temporary directories contain that word. The guard now looks only at the key's file name;
only `test-*` names are accepted as test keys. Test: `test_a_production_looking_key_path_is_refused` (passes).

**A5. Fencing code shipped DDL inside the package (packaging). Severity: low. Fixed.**
The fenced target's schema was in the shipped package, which breaks the DDL boundary test. The schema is now a test fixture.
Test: `test_runtime_ddl_boundary.py` (passes).

**A6. Authority check before recording: nothing is recorded when the authority is unknown (P1). Verified, no change needed.**
The epoch is read before the append. If it cannot be confirmed, the request is refused and nothing is written.

**A7. Duplicate disclosure path (P2): confirmed gated. Verified, no change needed.**
A retry discloses a stored authorization only after tenant, digest, principal, expiry, approval revocation, key revocation, epoch currency,
and the acknowledgement barrier have all passed.

## Residual risks (not closed by this pass)

**R-1. External side effects outside a fenced target.** The executor's epoch check and the side effect are two steps. For a target the system
does not control, a change of authority between them is not prevented. Strict mode refuses unsupported targets. No claim of universal
TOCTOU prevention is made (see `docs/architecture/fencing-invariants.md`).

**R-2. Executor is a Python reference.** P4 and P5 are reference code, not a deployed, hardened service. Their deployment is not reviewed.

**R-3. Physical fencing is local.** The reference fencer stops a local postmaster. A provider integration is not reviewed.

**R-4. Paths not reviewed in this pass.** Policy and key-registry signing internals, rate limits, the SDK's non-fencing surface, OIDC
beyond the one HTTP test, and the Helm and container configuration.

**R-5. Single author.** Every finding above was found and fixed by the author of the code. An independent reviewer may find others.

## Evidence

Tests named above, in `python/tests/` and `rust/tests/`. The regression at the head of this commit is recorded in the consolidated report.
