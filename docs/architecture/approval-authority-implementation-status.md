# Approval authority: implementation status (2026-12-29)

Branch: feat/approval-authority-http. Specification: docs/architecture/approval-authority-http-contract.md (PR #740).
Read this file before relying on any item below. The classes are cumulative and each is reached only if the previous one holds:
Implemented (source written) > Compiled (`cargo check` passes) > Unit-tested > Integration-tested (real PostgreSQL, real Core) > Security-validated.

## Status by item

| Item | Source | Compiled | Unit tested | Integration tested | Security validated |
|---|---|---|---|---|---|
| W1 identity assertions: rust/src/identity_assertion.rs, python/aigov_py/identity_assertion.py | yes | yes (lib and tests, low-footprint check) | Rust vector and unit tests: NOT RUN. Python: 37 vector tests PASS | no | no |
| Shared vectors: contracts/identity-assertion/{vectors,canonical_vectors}.json (29 + 6) | yes | n/a | Python reference agrees (generator checks before writing) | no | no |
| Approval revocation artifact (aigov.approval_revocation.v1): purpose in registry, Rust, Python | yes | NOT CHECKED | Python generator checks 11 vectors; pytest NOT RUN (repository disk guard) | no | no |
| Migration 0015 approval_revocations (append-only) | yes | not applied | no | NOT RUN | no |
| Transactional ordering: pg_ledger CheckInput with lock-time revocations; record_revocation / record_approval_revocation take ledger_heads FOR UPDATE | yes | NOT CHECKED | no | NOT RUN | no |
| Dedicated authorization keys (W2): rust/src/authorization_keys.rs, per-purpose keys, shared-seed refusal, self-test | yes | NOT CHECKED | unit tests written, NOT RUN | no | no |
| Versioned endpoints (W4): rust/src/approval_api.rs, /v1/* behind the tenant gate | yes | NOT CHECKED | no | NOT RUN | no |
| Production hybrid enforcement (W5): model_promoted branch in append_postgres; filesystem refusal; executor, run, audience, binding checks | yes | NOT CHECKED | no | NOT RUN | no |
| Compliance Engine client moved to /v1 paths; executor audience in authorization request | yes (CE integration branch) | NOT CHECKED (CE Rust) | no | NOT RUN | no |

Test changes that are not yet reconciled: rust/tests/authorization_pg.rs was rewritten to database-relative fixtures (base time read
from the database clock per test, passed explicitly; concurrency copies carry the base). It has NOT been compiled or run.

## Known gaps (not yet closed)
- CE has no executor role. Promotions reach Core under the agent credential, which the Core rule now refuses. CE needs an executor
  principal and its credential before end-to-end promotion works.
- Core's legacy consequential_tool_call path (approval consumption through execution_authorization) still exists alongside the hybrid
  path. Removing or replacing it is a decision for the owner; it is not changed here.
- The pinned Core revision in CE (rust/Dockerfile CORE_REF) is still 4fa1f328, which predates all of this. It must not be moved to this
  branch until the integration tests pass on the exact SHA.
- The argument binding excludes the server-written authenticated_* fields. The Compliance Engine's approval flow computes its binding from
  the promotion payload without those fields; the two must be checked together in the integration test.
- The ledger record of an approval and of an authorized event use the tenant as run id (pre-existing primitive behaviour). Run binding is
  enforced for the authorization by its run_id field at /evidence; the approval itself is tenant-scoped.

## Validation needed before merge (none has been run in this session)
1. cargo check --all-targets; cargo clippy -D warnings on the crate.
2. cargo test --lib identity_assertion authorization_keys; cargo test --test authorization_pg (PostgreSQL, AIGOV_TEST_PG_ADMIN_URL).
3. Python: pytest python/tests/test_identity_assertion_vectors.py python/tests/test_approval_revocation_vectors.py and the full suite.
4. Cross-repository: CE Core-backed lifecycle suite against a real Core built from the exact pinned SHA, with the executor role in place.
5. Migration rehearsal: 14 -> 15 on a copy of a production-shaped database.
