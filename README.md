# AIGov Core

An open-source runtime for recording and verifying governance decisions made by AI systems.

AIGov Core accepts structured evidence, evaluates configured governance rules, derives a `VALID`, `INVALID`, or `BLOCKED` result from the recorded evidence, and exposes an audit export whose hash chain can be checked. It is for engineering teams that need a reviewable decision record alongside their agent, model, or CI workflow.

[Quickstart](docs/quickstart-5min.md) · [Architecture](ARCHITECTURE.md) · [API contract](docs/runtime-api-contract.md) · [Public evidence viewer](https://huggingface.co/spaces/MonikaDvorackova/aigov-core-evidence-viewer)

![Recorded Core-backed smolagents trusted-execution demonstration](docs/demo/smolagents-trusted-execution.gif)

[Watch the 32-second MP4](docs/demo/smolagents-trusted-execution.mp4) · [Reproduce the run and verify its signed evidence](examples/integrations/huggingface/README.md#reproducible-smolagents-trusted-execution-demonstration)

> **Scope:** AIGov Core provides runtime and evidence infrastructure. It does not by itself establish compliance with the EU AI Act or any other law. Runtime governance enforcement is opt-in and tenant-scoped; its default mode is `off`.

## Why use it?

Application logs and distributed traces help explain what ran. They do not by themselves give you an append-only evidence record or a governance verdict derived from that record.

AIGov Core adds:

- **An append-only, tenant-scoped evidence ledger** with hash-linked records.
- **Ledger-derived verdicts** (`VALID`, `INVALID`, `BLOCKED`) and a stable audit export format.
- **Integrity checks** through the runtime verification route and offline export tools.
- **Portable governance artefacts** with deterministic structural validators.
- **Interfaces for existing systems:** HTTP API, Python SDK and CLI, GitHub Action patterns, and a local stdio MCP bridge.

This is a self-hostable runtime, not a hosted observability backend. It is different from a trace collector: the ledger projection is the source of the recorded governance verdict.

## Try it

The maintained [local runtime walkthrough](docs/quickstart-5min.md) is labelled **≤5 minutes**. Its basic HTTP flow needs Rust, Python 3.10+, a source checkout, and a writable ledger directory; PostgreSQL is optional. The project does not publish a crates.io package or prebuilt release binary, so this is not a one-command cold install.

For the first actual policy-controlled agent scenario, use the [Core-backed smolagents demo](examples/integrations/huggingface/README.md#reproducible-smolagents-trusted-execution-demonstration). After its documented prerequisites are ready (Rust, Python 3.10+, Docker Compose/PostgreSQL, source checkout, release binary built, and adapter dependencies installed), run the complete scenario with one command:

```bash
python examples/integrations/huggingface/smolagents_live.py --binary ./rust/target/release/aigov_audit --database-url "${AIGOV_DEMO_DATABASE_URL:-postgresql://postgres:postgres@127.0.0.1:5432/aigov}" --output-dir /tmp/aigov-smolagents-demo
```

This exercises the actual Core authorization and separate executor: read allowed, unapproved write blocked, altered arguments denied, exact approved action allowed, and replay denied. It writes a trace and audit export that the documented offline verifier checks. The model is deterministic test code and the action callback is synthetic; it does not call a live LLM or an external business system. CI runs this same path. This is one-command execution after setup; installation/build time is separate, and a sub-60-second end-to-end target has not been measured.

Other starting points:

- [5-minute local runtime quickstart](docs/quickstart-5min.md)
- [Runtime quickstart and route sequence](docs/quickstart-runtime.md)
- [Docker-based BLOCKED example](examples/local-demo/README.md)

The [public static evidence viewer](https://huggingface.co/spaces/MonikaDvorackova/aigov-core-evidence-viewer) loads a synthetic audit export in the browser and checks its record hash chain. It demonstrates evidence inspection and integrity checking, not policy enforcement, a real agent action, signature validation, or legal compliance.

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

| Interface | Status | What it does |
| --- | --- | --- |
| HTTP API and OpenAPI contract | Implemented | Submit evidence, read summaries and exports, verify ledger state. |
| Python SDK and `aigov` CLI | Implemented | Call runtime routes and validate portable standards artefacts. |
| GitHub Action patterns | Examples available | Use evidence checks in CI; see [the GitHub Action guide](docs/github-action.md). |
| Cursor plugin with stdio MCP bridge | Bundled reference integration | Exposes local repository checks to Cursor; see [its quickstart](.cursor-plugin/quickstart.md). |
| LangChain-style tool hook | Example available | Demonstrates a runtime call; dry-run by default. See [the example](examples/python-runtime-client/langchain_tool_hook.py). |
| smolagents trusted-execution adapter (`smolagents==1.26.0`) | Implemented reference integration; Core-backed scenarios run in CI | Routes registered tools through Core authorization and a separate executor. Write calls require distinct human approval; see [trust and limitations](docs/integrations/smolagents-trusted-execution.md) and the [reproducible demo](examples/integrations/huggingface/README.md#reproducible-smolagents-trusted-execution-demonstration). |
| LangGraph, OpenAI Agents SDK, PydanticAI, CrewAI, AutoGen | No verified enforcement adapter | No supported adapter or official endorsement is claimed. |

The smolagents adapter governs only calls routed through its registered wrappers; arbitrary Python, shell, `CodeAgent`, or other unwrapped tools can bypass it. Its executor verifies Core's signed authorization before invoking the registered performer. Separately, the runtime governance overlay defaults to `off`; `shadow` does not change the top-level runtime verdict, while `enforced` requires an operator-managed tenant allowlist. The general `/v1/runtime/evaluate` endpoint does not intercept every agent action. Read the [enforcement guide](docs/governance/runtime_enforcement_gate.md) and [smolagents trust assumptions](docs/integrations/smolagents-trusted-execution.md).

## Verification and trust assumptions

A valid hash-chain check means the supplied records are internally consistent with the chain head being checked. It does not, by itself, prove who created the records, that a real-world action occurred, or that the chain head came from a trusted party.

For offline signed-bundle verification, configure the trusted public key and follow the [signed export verifier guide](docs/signed-audit-export-verifier.md). The static evidence viewer runs in the browser and checks record-chain consistency; it is not a production verifier and does not establish signer identity. Use synthetic or public examples in hosted viewers.

## Benchmarks

The [auditability failure catalogue](benchmarks/auditability-failures/README.md) is a deterministic regression suite, not a performance benchmark. A separate [Rust file-backed ledger verification run](docs/evidence/benchmarks/ledger-verification-report-2026-11-30.md) measured the production verifier on synthetic 1k/10k/100k-record ledgers; the [raw output](docs/evidence/benchmarks/ledger-verification-run-2026-11-30.json) and command are published with environment and limitations. On one GitHub-hosted Linux x86_64 run, 100k intact records had a 165.3 ms median and 174.7 ms nearest-rank p95 (five repetitions). This excludes HTTP, PostgreSQL, concurrency, and durability; it is not a capacity guarantee or product comparison.

## Technical articles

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

## Contribute

Issues and pull requests are welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md), review [GOVERNANCE.md](GOVERNANCE.md) and [SECURITY.md](SECURITY.md), and check whether the relevant behavior is part of Core or the separate hosted platform. External code contributions require the project’s [CLA](docs/community/cla.md).

## License

AIGov Core is licensed under [AGPL-3.0](LICENSE).

If this project helps you make governance decisions easier to inspect and verify, consider starring the repository. It helps other engineers find the project.
