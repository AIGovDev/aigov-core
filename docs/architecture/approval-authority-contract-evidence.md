# Approval authority contract: evidence matrix for sections 3.4 to 4.10

Status: recorded at Core `15380f0c` (Rust tree `2992f3ec`). It lists each mandatory requirement of the HTTP contract
(`approval-authority-http-contract.md`, sections 3.4 to 4.10) with its implementation, its tests, and its result. A requirement is
"satisfied" only where the implementation matches the contract text and a test asserts it. Gaps are recorded as gaps.

Test location: `C` = Core test (`rust/tests`, or `rust/src` unit tests). `E` = Compliance Engine test against a real Core process on
PostgreSQL (`ce-pr1056-unit/rust/tests`). The engine is the compatibility consumer (CORE_REF `15380f0c`).

| Req | Contract text (short) | Implementation | Evidence | Result |
|---|---|---|---|---|
| 3.4 | Revocation body: approval_id, reason, identity_assertion bound to the approval | `approval_api.rs` `revoke_approval` (line ~502), identity verified with `revocation_binding(approval_id)` | E `approval_identity_http`: revocation requires the permission; E `approval_lifecycle_http::a_revoked_approval_authorizes_nothing_and_revoking_is_idempotent` | Satisfied |
| 3.4 | Verification: recorded approver is the principal; consumed approval is 409 APPROVAL_CONSUMED | `revoke_approval` PRINCIPAL_MISMATCH (line ~533); `pg_authorization::record_approval_revocation` returns approval_consumed | E `approval_identity_http::revocation_after_consumption_is_refused_as_not_revocable`; C `authorization_pg::an_approval_cannot_be_revoked_after_it_authorized_an_operation` | Satisfied (W4 code PRINCIPAL_MISMATCH for revoker mismatch, approved amendment) |
| 3.4 | Repeat is idempotent: revoked true, no second write | Revocation id derived from tenant and approval (`revocation_id_for`, line ~492). Storage checks under the head lock whether a stored revocation already names the approval (`pg_authorization.rs` line ~168) | C `authorization_pg::a_repeat_revocation_of_the_same_approval_writes_nothing_more` (PG, 2 revocations, 1 row, 1 evidence event); unit `revocation_id_tests` | **Fixed in this revision.** Before it, a repeat wrote a second row (defect found here) |
| 3.4 | Response 200 `{revoked, approval_id, recorded}` | `revoke_approval` line ~523 | C as above; E | Satisfied |
| 3.4 | Stable codes IDENTITY_INVALID, APPROVAL_NOT_FOUND, APPROVAL_CONSUMED | lines ~502 to ~525 | E `approval_identity_http` and `w4_refusal_codes_pg` | Satisfied (`APPROVER_NOT_RECORDED` renamed to `APPROVAL_NOT_FOUND`, approved amendment) |
| 3.5 | GET /approvals/{id} returns recorded, revoked, consumed, expires_at_utc, record_hash | `get_approval` (line ~325) | E `approval_lifecycle_http`, `w8_scenarios_pg` (status reads) | Satisfied |
| 3.5 | 404 APPROVAL_NOT_FOUND across tenants (indistinguishable from absent) | `recorded_approval` filters by tenant (`approval_api.rs` line ~196); `get_approval` returns APPROVAL_NOT_FOUND on no row | **No Core test asserts Core's 404 across tenants.** E `approval_lifecycle_http::another_tenants_approval_cannot_be_revoked_or_used` asserts the CE-layer refusal `APPROVAL_REQUEST_NOT_FOUND`, which is a different layer | **Not evidenced at Core. Open.** |
| 3.5 | `revoked` computed at read time through the verified revocation set | `revoked_approvals` (verifies each stored revocation again) | E `approval_lifecycle_http` (revoke then read) | Satisfied |
| 3.6 | GET /evidence-records/{run} in ledger order, record hashes, one snapshot | `get_evidence_records` (line ~554) | E `core_process_support` and evidence verification (`evidence_verification_http`, `run_not_found` reason) | Satisfied (engine consumer path) |
| 3.6 | 404 `run_not_found` when no records | line ~572 | E `evidence_verification_http:542` (reason `run_not_found`) | Satisfied. Note: that test asserts the verifier's reason; a direct 404 body assertion is not in Core |
| 4.6 | /approvals replay returns the recorded result; different body under same id is 409 | `register_approval` lines ~300 to ~316: same payload and envelope → 200 `recorded: false`; else 409 APPROVAL_ID_CONFLICT | E `approval_identity_http` (the conflicting registration returns APPROVAL_REQUEST_ALREADY_DECIDED or APPROVAL_ID_CONFLICT) | Satisfied for /approvals |
| 4.6 | /approval-revocations: different body under same id is 409 | Revocation stores no reason. A repeat with a different reason returns 200 `recorded: false` | none | **Deviation.** The contract's literal rule would need the reason to be part of the stored artifact. The reason is not part of the identity today. Owner decision: amend 4.6 (a revocation is identified by its approval, and a repeat is a replay whatever its reason), or store the reason and refuse a different one with 409 |
| 4.6 | No request creates a second authorization, consumption or entry on retry | `issue_authorization` checks `APPROVAL_ALREADY_CONSUMED`; consumption is under the lock | C `authorization_pg` race test (one commits, three replayed); E `approval_identity_db` retry tests | Satisfied |
| 4.10 | Historical approvals can be shown (3.5, 3.6) but not used by 3.2 or 3.3 | `issue_authorization` refuses an approval whose envelope is not `hybrid-v1` with `APPROVAL_LEGACY_REFUSED` (line ~429, `is_hybrid_approval`) | C unit `historical_approval_tests` (decision). No HTTP test yet: an end-to-end test needs a PostgreSQL ledger with a historical event and a configured authority | **Satisfied at the decision; HTTP evidence pending.** Commit (3.3) cannot use a historical approval because it needs a Core authorization, which is refused |
| 4.10 | Legacy identified by approval_kind legacy and refused for new authorization | The check uses the envelope profile (`hybrid-v1`), which is the stronger test. `approval_kind` is not checked | as above | Satisfied in substance; the identifier differs from the contract text (envelope, not approval_kind). Recorded for the owner |
| 4.7 | hybrid-v1 only; Ed25519-only artifacts refused | `is_hybrid_approval`; `approval_refusal_code` maps profile_not_allowed to DOWNGRADE_REFUSED | C unit `historical_approval_tests` and `approval_api` code map | Satisfied |

## Defects found and fixed in this revision

1. **Repeat revocation wrote a second row** (3.4). A fresh revocation id per request defeated `ON CONFLICT`. Fixed: deterministic id and a
   locked check in storage. Core `15380f0c`.
2. **Historical approvals failed through verification, not an explicit refusal** (4.10). Fixed: `APPROVAL_LEGACY_REFUSED` before
   verification. Core `15380f0c`.

## Open items

- 4.6 revocation body: a deviation that the owner must decide (above).
- 4.10: an HTTP test for `APPROVAL_LEGACY_REFUSED` against a PostgreSQL ledger with a historical event is not written.
- Fencing is not bound to the hybrid authorization (see `phase4-execution-record.md`). Not part of sections 3.4 to 4.10, but it blocks the
  Phase 4 migration of the fencing suites.
