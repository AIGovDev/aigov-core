# Approval authority: implementation status (2026-12-29)

> Historical implementation snapshot, retained as written on 29 December. For the later scoped declaration, open contract-equivalence questions and current evidence see [contract reconciliation](approval-authority-http-contract-reconciliation.md), [separation closure report](separation-closure-report.md) and [Phase 4 record](phase4-execution-record.md). Do not use the historical table as a current test result.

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
| Executor role: model_promoted and consequential_tool_call are executor-only (principals.rs), with unit tests | yes | NOT CHECKED | written, NOT RUN | no | no |
| Legacy authorization retired: no execution-authorization issuance on /evidence; legacy approval_event_id requests refused (LEGACY_AUTHORIZATION_RETIRED) | yes | NOT CHECKED | no | NOT RUN | no |
| Reserved fields: caller-supplied authenticated_* refused (RESERVED_FIELD) | yes | NOT CHECKED | no | NOT RUN | no |
| Argument binding vectors: scripts/argument_binding/generate_argument_binding_vectors.py; contracts/argument-binding/vectors.json NOT generated | generator yes | n/a | NOT RUN | no | no |

Legacy consumers affected by the retirement (inventory, Core, 29 non-test files): python/aigov_py/runtime/adapters/smolagents.py,
python/aigov_py/trusted/{actors,integration,policy}.py, examples/integrations/{huggingface,langgraph,pydantic-ai,kubernetes-runtime-image},
examples/agent-reference, examples/customer-pilot; Rust: aigov_api, approval_evidence, audit_export (historical verification unchanged),
bundle, execution_authorization, ledger_migration, pg_ledger, policy_engine, policy_store, principals. The integrations and examples
must move to the hybrid path (request authorization, then submit with authorization and approval) or they are refused explicitly.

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
