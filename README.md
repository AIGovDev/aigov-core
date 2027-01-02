# AIGov Core

**Permission is all you need.**

An open-source runtime for recording and verifying governance decisions made by AI systems.

AIGov Core accepts structured evidence, evaluates configured governance rules, derives a `VALID`, `INVALID`, or `BLOCKED` result from the recorded evidence, and exposes an audit export whose hash chain can be checked. It is for engineering teams that need a reviewable decision record alongside their agent, model, or CI workflow.

**How Core fits into AIGov:** Core is the open-source runtime and evidence-ledger component. The wider AIGov infrastructure also includes the separately maintained Compliance Engine for compliance workflows and APIs, plus hosted platform services and integrations. The components have related responsibilities, but are separate products with distinct deployment and licensing boundaries. See [govbase.dev](https://govbase.dev/) for the broader product overview.

## Start here

| Your goal | Start with |
| --- | --- |
| Inspect an example without installing anything | [Open the synthetic evidence viewer](https://huggingface.co/spaces/MonikaDvorackova/aigov-core-evidence-viewer). It checks record-chain consistency in the browser. |
| Try the runtime locally | [Run the Docker quickstart](#try-it-locally). It requires Docker Compose v2, curl and Python 3. The sample returns `BLOCKED` by design. |
| Explore agent action evidence without an account | [Compare a matching write, a wrong value, and missing evidence](https://govbase.dev/agent-action-check). Illustrative records; no runtime connection. |
| Compare monitoring and runtime enforcement | [Choose a reproducible benchmark](docs/research/public-evidence-index.md#compare-decisions-and-effects), including an offline Python-only experiment and a native Core replay. |
| Find your framework | [Choose a scoped integration reference](https://github.com/AIGovDev/aigov-integrations/blob/057a43180bd27ca8014b43b4ffef562b8fc47eeb/COMPATIBILITY.md) or [the agent-framework pack](https://github.com/AIGovDev/aigov-integrations/blob/057a43180bd27ca8014b43b4ffef562b8fc47eeb/AGENT_RUNTIME_REFERENCES.md) for LangGraph, LangChain, Pydantic AI and others. Check version, tests and limitations. |
| Make a first contribution | [Choose a task](docs/project/contributor_quickstart.md#1-pick-a-small-task). No code needed to [report an independent reproduction in #598](https://github.com/AIGovDev/aigov-core/issues/598). |

For design and integration details, see [Architecture](ARCHITECTURE.md), the [API contract](docs/runtime-api-contract.md), and the [independent replication protocol](docs/research/independent-replication.md). The [Glama MCP listing](https://glama.ai/mcp/servers/AIGovDev/aigov-core) describes the local bridge.

![Recorded Core-backed smolagents trusted-execution demonstration](docs/demo/smolagents-trusted-execution.gif)

[Watch the 32-second MP4](docs/demo/smolagents-trusted-execution.mp4) · [Reproduce the run and verify its signed evidence](examples/integrations/huggingface/README.md#reproducible-smolagents-trusted-execution-demonstration)

**Independent community reproduction.** [@hummbl-dev reported](https://github.com/huggingface/smolagents/issues/2117#issuecomment-7838179045) three identical runs of the unmodified synthetic ticket fixture at [PR #594](https://github.com/AIGovDev/aigov-core/pull/594), pinned to [`6320513d40`](https://github.com/AIGovDev/aigov-core/tree/6320513d402b48ad6c0ca7ca70a7971bfbff6a79). The observed effect counts were **0** for a denied call, **1** for an approved call, and **0** for an approved no-op. The fixture read final state directly from SQLite, separately from the adapter verdict. This reproduces the pinned synthetic fixture, not a production deployment or an endorsement by Hugging Face.

> **Scope:** AIGov Core provides runtime and evidence infrastructure. It does not by itself establish compliance with the EU AI Act or any other law. The runtime governance mode `AIGOV_RUNTIME_GOVERNANCE_ENFORCEMENT` (`off` by default, `shadow`, `enforced` for allowlisted tenants) is parsed and reported by `GET /ready`, and its decision rules are implemented and unit-tested (`rust/src/governance_mode.rs`). The internal authenticated `POST /governance-preview` applies the decision rules to a ledger-derived verdict, but cannot authorize execution. The intended preview endpoint `POST /v1/runtime/evaluate` and its governance overlay producers are specified in `docs/governance/runtime_enforcement_gate.md` but not implemented. `GET /compliance-summary` is unaffected by the mode.

## Why use it?

Application logs and distributed traces help explain what ran. They do not by themselves give you an append-only evidence record or a governance verdict derived from that record.

AIGov Core adds:

- **An append-only, tenant-scoped evidence ledger** with hash-linked records.
- **Ledger-derived verdicts** (`VALID`, `INVALID`, `BLOCKED`) and a stable audit export format.
- **Integrity checks** through the runtime verification route and offline export tools.
- **Portable governance artefacts** with deterministic structural validators.
- **Interfaces for existing systems:** HTTP API, Python SDK and CLI, GitHub Action patterns, and a local stdio MCP bridge.

This is a self-hostable runtime, not a hosted observability backend. It is different from a trace collector: the ledger projection is the source of the recorded governance verdict.

### When you probably do not need Core

If your question is only which component ran, how long it took, or what it returned, start with the logs and traces you already collect. If you need only a searchable history, a conventional audit log may be enough. Consider Core when you need a governance verdict derived from recorded evidence; controlling an operation still requires an enforcement point on the path to the side effect.

[Where to put the check](docs/governance/evidence-and-enforcement-boundaries.md) · [Public results and limitations](docs/research/public-evidence-index.md)

## Run an example

- [Check an agent action in the browser](https://govbase.dev/agent-action-check). Compare approved and observed results with synthetic records; no account or runtime required.
- [Prefect: independently read back a synthetic ticket update](examples/integrations/prefect/README.md). Local Prefect 3.9.8 pause/resume API, SQLite fixture and [five smoke outcomes](examples/integrations/prefect/smoke-results.jsonl). This example does not call or require AIGov Core and is not production enforcement.
- [smolagents: reproduce a Core-backed run and verify the evidence](examples/integrations/huggingface/README.md#reproducible-smolagents-trusted-execution-demonstration).

## Try it locally

**Agent authorization quickstart:** [Run four real Core authorization scenarios](examples/authorization-quickstart/README.md) with a pinned prebuilt artifact, Python and disposable PostgreSQL. Observe the actual synthetic ticket state separately from signed authorization and execution receipts.

**Fastest real runtime demo:** Docker Compose starts the audit service and PostgreSQL; a small fixture then writes one synthetic event and checks the response, export, and hash chain.

You need Docker with Compose v2, `curl`, and Python 3. **You do not need to install Rust or the AIGov Python package on your machine.** Docker builds the Rust service on first launch, which can take a few minutes.

```bash
git clone https://github.com/AIGovDev/aigov-core.git && cd aigov-core && bash scripts/quickstart-local.sh
```

Already cloned? Run `bash scripts/quickstart-local.sh`. Use a local Docker Engine with port 8088 available. The script starts the dedicated `aigov-quickstart` Compose project, waits for local liveness, creates a fresh synthetic run, and fails if any smoke assertion fails. It does not need hosted credentials. It leaves the local stack running and retains the data volume.

The script checks `POST /evidence`, the ledger-derived `BLOCKED` verdict, the audit export, and `/verify`. **`BLOCKED` is expected:** the sample contains one synthetic discovery event and does not provide the evidence needed for promotion. This demo makes no live model call, does not act on an external system, and does not establish legal compliance.

Stop the local services when finished:

```bash
docker compose --project-name aigov-quickstart down
```

The Compose file sets `AIGOV_ENVIRONMENT=dev`, binds the demo API to localhost, and uses the development key `test-key`. Keep it local; do not expose it to a network or use it for a deployed environment.

The Compose service builds from the repository's root `Dockerfile` (`context: .`), the same image that the release scan checks. PostgreSQL stays on the private Compose network and is not published to a host port; only the API is bound to `127.0.0.1:8088`.

- [Inspect a sample export in the browser](https://huggingface.co/spaces/MonikaDvorackova/aigov-core-evidence-viewer) — static synthetic evidence, no local install.
- [Build and run the runtime without Docker](docs/quickstart-runtime.md)
- [Connect to a hosted Core backend](docs/customer-onboarding-10min.md)
- [Run the policy-controlled smolagents integration](examples/integrations/huggingface/README.md#reproducible-smolagents-trusted-execution-demonstration)

## How the pieces fit

```mermaid
flowchart LR
    A["Agent, model, or CI workflow"] --> B["HTTP API or Python client"]
    B --> C["Policy and evidence checks"]
    C --> D["Tenant-scoped append-only ledger"]
    D --> E["Verdict and audit export"]
    E --> F["Online or offline integrity verification"]
```

For the mounted routes, authentication, data model, and trust boundaries, see the [runtime API contract](docs/runtime-api-contract.md) and [architecture notes](ARCHITECTURE.md).

## Integrations

The [AIGov Integrations Hub](https://github.com/AIGovDev/aigov-integrations) indexes scoped local reference implementations, version pins, reproduction instructions, results and known limitations. These AIGov-maintained examples are not a supported integration matrix, evidence of production adoption, or upstream endorsements.

| Interface | Status | What it does |
| --- | --- | --- |
| HTTP API and OpenAPI contract | Implemented | Submit evidence, read summaries and exports, verify ledger state. |
| Python SDK and `aigov` CLI | Implemented | Call runtime routes and validate portable standards artefacts. |
| GitHub Action patterns | Examples available | Use evidence checks in CI; see [the GitHub Action guide](docs/github-action.md). |
| Cursor plugin with stdio MCP bridge | Bundled reference integration | Exposes local repository checks to Cursor; see [its quickstart](.cursor-plugin/quickstart.md). |
| LangChain-style tool hook | Example available | Demonstrates a runtime call; dry-run by default. See [the example](examples/python-runtime-client/langchain_tool_hook.py). |
| smolagents trusted-execution adapter (`smolagents==1.26.0`) | Implemented reference integration; Core-backed scenarios run in CI | Routes registered tools through Core authorization and a separate executor. Write calls require distinct human approval; see [trust and limitations](docs/integrations/smolagents-trusted-execution.md) and the [reproducible demo](examples/integrations/huggingface/README.md#reproducible-smolagents-trusted-execution-demonstration). |
| OpenAI Agents SDK | Scoped local benchmark available | [Scripted execution-boundary replay](https://github.com/AIGovDev/aigov-openai-agents-runtime-benchmark) uses actual Core and a separate executor; no supported adapter or official endorsement is claimed. |
| LangGraph, PydanticAI, CrewAI, AutoGen | No verified enforcement adapter | No supported adapter or official endorsement is claimed. |

The smolagents adapter governs only calls routed through its registered wrappers; arbitrary Python, shell, `CodeAgent`, or other unwrapped tools can bypass it. Its executor verifies Core's signed authorization before invoking the registered performer. Separately, the runtime governance overlay defaults to `off`; `shadow` does not change the top-level runtime verdict, while `enforced` requires an operator-managed tenant allowlist. The general `/v1/runtime/evaluate` endpoint does not intercept every agent action. Read the [enforcement guide](docs/governance/runtime_enforcement_gate.md) and [smolagents trust assumptions](docs/integrations/smolagents-trusted-execution.md).

## Runtime enforcement gate (approval and authorization)

Core enforces one consequential operation: a promotion of a model version (`model_promoted`). Nothing else is authorized, and any other
write tool is refused. The gate works as follows:

1. A human approver signs the promotion. An identity gateway attests the human. Core records the approval (`POST /v1/approvals`).
2. Core issues a hybrid-signed authorization for that approval, bound to the exact arguments, tool, tenant, run and executor
   audience (`POST /v1/authorizations`). When fencing is configured, the authorization carries the fencing epoch of the authority that
   issued it, and Core refuses to issue unless the quorum confirms that epoch.
3. The executor verifies the authorization against the pinned trust, checks the epoch with the quorum, and commits the operation at Core
   (`POST /evidence`). The commit consumes the approval. Only a commit recorded in this call can lead to the side effect.
4. A revocation (`POST /v1/approval-revocations`) is signed and persisted. A revoked approval authorizes nothing. A consumed approval is
   not revocable.

What the test suites verify (details in [docs/architecture/commit-semantics.md](docs/architecture/commit-semantics.md) and
[docs/architecture/approval-authority-contract-evidence.md](docs/architecture/approval-authority-contract-evidence.md)):

- One approval is consumed once across several Core processes on one database, including concurrent attempts and a host killed mid-flight.
- A duplicate commit (the same authorization committed again, on the same or another host) never causes a second side effect from the
  executor. The duplicate is confirmed by reading the record back from Core first.
- A conflicting revocation reason for one approval is refused with HTTP 409; an identical retry is a replay that writes nothing.
- An approval recorded before the hybrid contract is read-only and cannot authorize (`APPROVAL_LEGACY_REFUSED`).
- With fencing configured, a stale authority's authorization is refused by the executor and by Core's commit, and a fenced Core with no
  authority issues and commits nothing.

What is not claimed:

- Exactly-once external side effects. The executor guarantees at most once per recorded commit. A target that must apply each operation
  exactly once needs its own idempotency on the `execution_key` the executor passes.
- Production identity. The identity gateway in the test suites is a test stand-in. No production gateway is wired in this repository.
- Other write tools, or arbitrary tool calls outside the `model_promoted` operation.
- Production billing. Four Stripe tests that need a live test-mode credential are not run here (`NOT RUN — OUTSIDE SEPARATION CLOSURE
  SCOPE`). A production billing release requires them.

## Verification and trust assumptions

A valid hash-chain check means the supplied records are internally consistent with the chain head being checked. It does not, by itself, prove who created the records, that a real-world action occurred, or that the chain head came from a trusted party.

See [What does this evidence prove?](docs/evidence-limits.md) for the distinction between approval, reported execution, and observed effects.

For offline signed-bundle verification, configure the trusted public key and follow the [signed export verifier guide](docs/signed-audit-export-verifier.md). The static evidence viewer runs in the browser and checks record-chain consistency; it is not a production verifier and does not establish signer identity. Use synthetic or public examples in hosted viewers.

## Benchmarks

**Decision-only checks versus signed authorization.** In the [fixed OpenAI Agents SDK replay](https://github.com/AIGovDev/aigov-openai-agents-runtime-benchmark/tree/8bef8eba14841e2c5ac56126d97d1f1f67959905), the direct and decision-only arms each produced 8/8 ineligible SQLite effects; the governed arm produced 0/8, with 4/4 healthy eligible effects in every arm. Across all eligible proposals, direct and decision-only produced 6/8 effects versus 4/8 governed, including stipulated outage and performer-refusal cases. These are counts from a small scripted local fixture, not population estimates, a live model evaluation, or a comparison against the SDK's own approval controls.

**Learned monitoring versus gating.** The [Python-only synthetic comparison](https://github.com/AIGovDev/aigov-monitoring-enforcement-benchmark/tree/6338c277ebf30432a060028c1189a866ba9ee5fe) demonstrates a separate toy policy and learned classifier, without native Core or a model API. See [the evidence index](docs/research/public-evidence-index.md#compare-decisions-and-effects) for exact reproduction options, observed outcomes and limitations.

- [Offline audit verifier challenge](benchmarks/offline-verifier-challenge/README.md): a five-case (including the missing-manifest regression) synthetic conformance test with raw verification results and independent replication protocol (not a performance benchmark or independent validation).

The [auditability failure catalogue](benchmarks/auditability-failures/README.md) is a deterministic regression suite, not a performance benchmark. A separate [Rust file-backed ledger verification run](docs/evidence/benchmarks/ledger-verification-report-2026-11-30.md) measured the production verifier on synthetic 1k/10k/100k-record ledgers; the [raw output](docs/evidence/benchmarks/ledger-verification-run-2026-11-30.json) and command are published with environment and limitations. On one GitHub-hosted Linux x86_64 run, 100k intact records had a 165.3 ms median and 174.7 ms nearest-rank p95 (five repetitions). This excludes HTTP, PostgreSQL, concurrency, and durability; it is not a capacity guarantee or product comparison.

## Technical articles

- [A readable audit ZIP is not a verified execution record](docs/articles/readable-zip-is-not-verified-evidence.md)

- [Enforcing governance policies in an AI agent workflow](docs/articles/enforcing-agent-workflow-policies.md)
- [Building independently verifiable AI decision records](docs/articles/independently-verifiable-decision-records.md)
- [Integrating governance controls into an existing agent framework](docs/articles/integrating-governance-into-agent-frameworks.md)

## Documentation

- [5-minute quickstart](docs/quickstart-5min.md)
- [Runtime API and route contract](docs/runtime-api-contract.md)
- [Architecture](ARCHITECTURE.md)
- [Open-source scope](OPEN_SOURCE_SCOPE.md)
- [Reconstructible agent demo](docs/reconstructible-agent-demo.md)
- [Standards registry and interchange specification](docs/standards/interchange-specification.md)
- [Test scope and limitations](docs/test-scope.md)
- [Security policy](SECURITY.md)
- [Release checklist](docs/releases/release-checklist.md)

## Start contributing

New to AIGov Core? You can start with a local reproduction or a small documentation change; you do not need a hosted account or an external model API.

- [First contribution guide](docs/project/contributor_quickstart.md) — public fork, test commands, and PR workflow.
- [Contributor sprint (#723)](https://github.com/AIGovDev/aigov-core/issues/723) — existing documentation, integration and engineering tasks grouped by experience.
- [Reproduce the evidence-verification fixture (#598)](https://github.com/AIGovDev/aigov-core/issues/598) — report successes, failures, or setup friction.
- [Document a synthetic evidence request/response (#143)](https://github.com/AIGovDev/aigov-core/issues/143) — a focused first documentation contribution.
- [Integration validation tasks](https://github.com/AIGovDev/aigov-core/issues?q=is%3Aissue+is%3Aopen+label%3Aintegration-request+label%3A%22help+wanted%22) — check open tasks for your framework.
- [All open good first issues](https://github.com/AIGovDev/aigov-core/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22).

Please report security vulnerabilities privately using [SECURITY.md](SECURITY.md). External replication reports do not establish production guarantees, certification, or endorsements.

## Contribute

Issues and pull requests are welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md), review [GOVERNANCE.md](GOVERNANCE.md) and [SECURITY.md](SECURITY.md), and check whether the relevant behavior is part of Core or the separate hosted platform. External code contributions require the project’s [CLA](docs/community/cla.md).

## License

AIGov Core is licensed under [AGPL-3.0](LICENSE).

If this project helps you make governance decisions easier to inspect and verify, consider starring the repository. It helps other engineers find the project.
