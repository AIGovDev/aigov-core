# Legacy integration inventory (approval authority retirement)

Status as of Core `c72f5457`. The inventory lists every consumer of the retired promotion and approval paths, with what it does
today and what it needs. Historical evidence is preserved, not rewritten.

Retired paths: a promotion or consequential call that names a legacy approval (`human_approved`, `approved_human_event_id`,
`approval_event_id`) without a hybrid authorization. Core refuses these. The replacement path is hybrid: the human approval is verified
by Core, the executor requests a hybrid authorization, and the operation is submitted with the authorization and the approval.

## A. Live consumers (code), status by item

| Consumer | Kind | Status | What it needs |
|---|---|---|---|
| `python/aigov_py/runtime/adapters/smolagents.py` | SDK adapter | **Pending migration** | Delegates writes to `submit_write`, which submits `consequential_tool_call` with a bare `approval_event_id`. Refused today. |
| `python/aigov_py/trusted/actors.py` | SDK | **Pending migration** | `ApproverActor.decide` records `human_approved`; `AgentActor.submit_write` submits the legacy form. Refused today. |
| `python/aigov_py/trusted/integration.py` | SDK | **Pending migration** | `Integration.call` passes `approval_event_id` to `submit_write`. Refused today. |
| `python/aigov_py/trusted/policy.py` | SDK | **Pending migration** | Policy documents name the legacy approval fields. |
| `examples/integrations/huggingface/smolagents_live.py` | example | **Pending migration** | Uses the legacy path through the smolagents adapter. |
| `examples/integrations/langgraph/run_demo.py` | example | **Pending migration** | Legacy approval and promotion events. |
| `examples/integrations/pydantic-ai/pydantic_ai_live.py` | example | **Pending migration** | Legacy approval and promotion events. |
| `examples/integrations/kubernetes-runtime-image/run_demo.py` | example | **Pending migration** | Legacy approval and promotion events. |
| `examples/agent-reference/**` (scenarios, trusted scenarios, trusted benchmark, negative controls, policy) | example | **Pending migration** | Legacy approval and promotion events; results are recorded under `results/` (see section B). |
| `examples/customer-pilot/{pilot_workflow,pilot_report}.py` | example | **Pending migration** | Legacy approval and promotion events. |
| `examples/human-approval-runtime/run_human_approval.py` | example | **Pending migration** | Legacy approval events. |
| `examples/demo_aigov.py`, `examples/openai-runtime-audit/`, `examples/reconstructible-agent-demo/`, `examples/reference-runtime-common/lifecycle.py`, `examples/talk-demo/*.sh` | examples and demos | **Pending migration** | Legacy references; each runs against a Core that now refuses the legacy form. |
| `.github/workflows/agent-reference.yml`, `.github/workflows/aigov-smoke.yml` | CI | **Pending migration** | Run the legacy examples. Actions are unavailable (billing), so these are not run here. |
| Rust: `aigov_api`, `approval_evidence`, `bundle`, `execution_authorization`, `ledger_migration`, `pg_ledger`, `policy_engine`, `policy_store`, `principals` | Core source | **Migrated** (retirement implemented) | Legacy issuance is disabled; a legacy approval reference without a hybrid authorization is refused; the executor role is required for consequential operations. |
| Rust: `audit_export` | Core source | **Historical verification preserved** | Verifies historical exports unchanged. |

## B. Historical artifacts (preserved, not modified)

These record what happened under the earlier contract. They are kept as evidence, and their hashes must not change.

- `docs/evidence/*.json` (tracked, 191 files): sealed evidence bundles and run records.
- `docs/packs/*/bundle.json`: a sealed pack.
- `docs/decisions/*`: owner acceptance records.
- `output/`, `reports/`, `experiments/output/`: generated outputs. Untracked in this repository, reproducible from the scripts that produce them.

## C. Documentation (describes the legacy workflow)

Documentation that teaches the retired flow is updated to the hybrid flow with the integration above, not before. The list is in the
Core repository under `README.md`, `ARCHITECTURE.md`, `DEMO_FLOW.md`, `ENTERPRISE_LAYER.md`, and `docs/` (including
`docs/manual-evidence-flow.md`, `docs/authentication-guide.md`, `docs/operations/*`, `docs/audit-handoff/*`, `docs/customer-policy-modules.md`,
`docs/cvut-teaching.md`). Each page is updated together with the integration it describes.

## D. Decision required before the SDK and the examples can be migrated

The hybrid path needs a gateway that signs identity assertions, and an approver that signs a hybrid approval over the arguments.
In the Compliance Engine these live in the engine and in test fixtures. The standalone SDK (`aigov_py.trusted`) runs Core locally and
has neither: it would need to hold a gateway signing key, which is a security-boundary decision (where the key lives, who may use it).
That is not an ordinary implementation choice, so the SDK migration waits for that decision. The examples depend on the SDK.

Until then each pending consumer is **refused explicitly** by Core, never silently accepted: on the filesystem backend the legacy
consequential call is refused with `HYBRID_REQUIRES_POSTGRES` (pinned by `rust/tests/approval_before_authorization.rs`), and the
PostgreSQL refusal `LEGACY_AUTHORIZATION_RETIRED` is in the code but not yet pinned by a test.

## E. Verification performed for this inventory

- `rust/tests/approval_before_authorization.rs`: an executor's legacy consequential call is refused and writes nothing.
- `rust/tests/runtime_core_integration.rs`: a legacy promotion is refused (`HYBRID_REQUIRES_POSTGRES`), and the run's verdict is not VALID.
- Compliance Engine `rust/tests/runtime_promotion_hybrid_pg.rs`: a legacy promotion is refused on PostgreSQL
  (`HYBRID_AUTHORIZATION_REQUIRED`) with nothing recorded.
