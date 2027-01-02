# Examples under the hybrid authorization contract

Status: **unavailable**, explicitly. Each Python entry point listed below stops with a message before it does anything. The guard
is at the top of each file. Nothing here is a supported integration until it is migrated.

## Why

The examples were written for the retired approval and authorization path: generic approval events (`human_approved`), a
consequential submission with an approval event id (`submit_write`), an Ed25519 pinned authorization key, or the local key
registry. Core refuses all of these. The hybrid contract authorizes one consequential tool, `model_promoted`, and requires an
approval recorded through the approval lifecycle, with a hybrid authorization. See
`docs/architecture/decision-a-cleanup-inventory.md` and `docs/architecture/separation-closure-report.md`.

## Files and what migration needs

| File | Retired path | Migration needs |
|---|---|---|
| `agent-reference/aigov_agent_reference/core_gate.py` | Core client for the retired submission | the approval lifecycle through the gateway port, `approval_flow.Authorizer` |
| `agent-reference/aigov_agent_reference/core_policy.py` | policy with the retired approval gates | the `model_promoted` policy rule (`trusted/policy.py`) |
| `agent-reference/aigov_agent_reference/core_trusted.py` | trusted SDK with `submit_write` | `Integration.authorize` and `execute` |
| `agent-reference/aigov_agent_reference/gate.py` | gate on the retired approval | lifecycle approval and authorization |
| `agent-reference/aigov_agent_reference/trusted_benchmark.py` | benchmark over the retired path | re-run against the hybrid path |
| `agent-reference/aigov_agent_reference/trusted_scenarios.py` | scenarios with the v1 domain | hybrid bundles (`tests/hybrid_fixtures.py`) |
| `agent-reference/negative_controls.py` | negative controls for the retired path | hybrid negative controls (see `test_trusted_executor_hybrid.py`) |
| `agent-reference/service/trust_setup.py` | sets up the retired key registry | signed trust manifest (`AIGOV_TRUST_MANIFEST_FILE`, anchored at startup; replaces the retired `AIGOV_AUTHORIZATION_TRUST_FILE`) |
| `authorization-quickstart/run.py` | pinned to an older Core build and the retired flow | a new Core validation pin and the lifecycle flow |
| `customer-integration/quickstart.py`, `acme/app.py`, `acme/validate.py` | retired approve and submit | lifecycle flow; write tools must be `model_promoted` |
| `customer-pilot/pilot_config.py`, `pilot_launch.py`, `pilot_report.py`, `pilot_workflow.py` | retired approver actor | lifecycle flow with the gateway port |
| `guide-driven-boundary/run.py` | retired approval | lifecycle flow |
| `integrations/aionara/run_core.py` | retired submission | lifecycle flow |
| `integrations/github-build-provenance/run_demo.py` | retired approval | lifecycle flow for `model_promoted` only |
| `integrations/huggingface/smolagents_live.py` | retired adapter call | the smolagents adapter, now on `Authorizer` (done) plus the lifecycle |
| `integrations/kubernetes-runtime-image/run_demo.py` | retired approval | lifecycle flow for `model_promoted` only |
| `integrations/langgraph/run_demo.py` | retired approval | lifecycle flow |
| `integrations/pydantic-ai/pydantic_ai_flow_helpers.py`, `pydantic_ai_live.py` | retired approval | lifecycle flow |
| `integrations/temporal/run_demo.py` | retired approval | lifecycle flow |
| `mcp-trusted-execution/approve_template_request.py` | retired approval | none: the MCP server refuses governed writes (see its tests) |

Non-code files (`README.md`, `INTEGRATION.md`, `results/*.json`) describe the retired path and are kept as historical evidence. Their
results are not regenerated.

## Not migrated here, and why

The migration of each example is a flow rewrite, and most flows have no approval-recording path yet: the identity gateway and its
approval submission are not wired to a runtime in this repository. An example cannot be migrated without that. Until the gateway is
wired, the lifecycle is exercised by `python/tests/test_trusted_core_e2e.py` (real Core) and `python/tests/test_trusted_executor_hybrid.py`.

## The canonical quickstart: why it is blocked, not migrated

`authorization-quickstart` is pinned to a published historical reproducibility asset: a Linux x86-64 Core binary (`aigov_audit`, Core
`b5c898ec`, SHA-256 pinned in `quickstart.sh`) and an SDK wheel (`aigov_py-0.4.0rc1`, pinned). That archive is preserved unchanged as
historical evidence. Migrating the quickstart means a new pinned artifact pair built for the hybrid contract. This environment cannot
produce the Linux x86-64 Core artifact, and a locally built macOS binary would not be the artifact the quickstart pins. The migration is
therefore blocked on a release artifact. Its run script stays disabled until that artifact exists and is pinned.

## Gateway integration: where it is validated

The identity gateway's approval path is validated in the Compliance Engine's isolated tests against a real Core process on PostgreSQL:
`approval_identity_http`, `approval_identity_db`, `approval_lifecycle_http`, `w8_scenarios_pg` and `hybrid_promotion_e2e_pg` (engine
branch `agent/aigov-separation-integration`). A production gateway is not wired to any runtime in this repository, and this record does
not claim one.

## Classification of the 26 disabled examples (review of 2027-01-01)

Grounds: the tool names each file uses, read from its source. Core authorizes one consequential tool, `model_promoted`. Anything else is
unsupported functionality under the approved scope, and it is not expanded to make an example run.

**A. Migratable within the supported scope (not yet migrated):**
- `integrations/github-build-provenance/run_demo.py`. It promotes an artifact with the tool `promote_artifact`. Migration renames the
  tool to `model_promoted` and sends a promotion payload. It is a candidate, not a verified migration.

**B. Demonstrate unsupported functionality (generic write tools Core does not authorize):**
- `authorization-quickstart/run.py` (`resolve_ticket`). This is the canonical quickstart. Its write is not a promotion, so it cannot be
  migrated faithfully within scope. Its historical pinned artifact stays as it is.
- `customer-pilot/*` (customer record create, read, update, delete and export tools).
- `guide-driven-boundary/run.py` (`reserve_slot`).
- `agent-reference/negative_controls.py` and `agent-reference/aigov_agent_reference/trusted_scenarios.py` (`create_file`, a repository write).
- `customer-integration/*` (`pay_vendor`, which the consumer test also refuses).
- `integrations/langgraph`, `integrations/temporal`, `integrations/pydantic-ai`, `integrations/aionara`,
  `integrations/kubernetes-runtime-image`, `integrations/huggingface` (generic write tools; their promotion mentions are documentation).

**C. Formally retire (they depend on the retired registry, gate or approval path, or on a removed surface):**
- `agent-reference/service/trust_setup.py`: sets up the retired key registry.
- `agent-reference/aigov_agent_reference/core_gate.py`, `core_policy.py`, `gate.py`: the retired Core gate and policy.
- `agent-reference/aigov_agent_reference/trusted_benchmark.py`: a benchmark of the retired path.
- `mcp-trusted-execution/approve_template_request.py`: governed writes are refused by the MCP server.
- `integrations/pydantic-ai/pydantic_ai_flow_helpers.py`, `pydantic_ai_live.py`, `integrations/aionara/run_core.py`,
  `integrations/kubernetes-runtime-image/run_demo.py`, `integrations/huggingface/smolagents_live.py`, `customer-integration/acme/*`,
  `customer-integration/quickstart.py`, `customer-pilot/pilot_launch.py`, `pilot_report.py`, `pilot_workflow.py`, `pilot_config.py`:
  these use the retired approver and submission surfaces directly. They are retired, not migrated. Any future example of this kind is written
  against the lifecycle, not restored from these files.

Counts: 1 migratable candidate, 13 unsupported functionality, and the remaining 12 formally retired (group C). The classification is a
judgement from the source, so a file in group B or C that has a real promotion flow would move to group A on review. No disabled example
is a successful migration.

## Retired consumers (explicit retirement, not migration)

Retirement is a valid disposition for historical consumers that depend on the obsolete approval and authorization paths. A retired
consumer does not run that path. Its guard stops it before any import or network call, and the supported replacement is named.
The list is enforced by `python/tests/test_retired_consumers.py`.

| Consumer | Disposition | Supported replacement |
|---|---|---|
| `aigov run demo`, `aigov run demo-deterministic`, `aigov demo-golden-path` (CLI) | Retired: refuse with EX_USAGE and send nothing | `examples/model-promotion-quickstart` |
| `examples/demo_aigov.py`, `examples/openai-runtime-audit/`, `examples/human-approval-runtime/`, `examples/reconstructible-agent-demo/`, `examples/talk-demo/02-approve-and-promote.sh` | Retired: guard before any import or submission | `examples/model-promotion-quickstart` |
| `examples/reference-runtime-common/lifecycle.py` `human_approved` | Retired: raises. The discovery and evaluation helpers used by supported integrations are unchanged | `examples/model-promotion-quickstart` |
| `examples/authorization-quickstart/` | Retired (historical artifact; `run.py` refuses) | `examples/model-promotion-quickstart` |
| Examples under `examples/integrations/`, `examples/agent-reference/` (negative controls, trusted benchmark and scenarios), `examples/customer-pilot/` | Retired earlier: "UNAVAILABLE under the hybrid authorization contract" guards | the trusted SDK lifecycle (`aigov_py.trusted`) |
| MCP governed write | Refused: the server answers with a refusal and invites no approval | the trusted SDK lifecycle |

Supported and validated: the trusted SDK lifecycle (`test_trusted_core_e2e.py`, 7/7 against a real Core on PostgreSQL), the smolagents
adapter (its write path goes through the trusted authorizer and the approval artifact), and the model-promotion quickstart.

Not claimed: a production identity gateway. The gateways in these validations are test and demonstration stand-ins.
