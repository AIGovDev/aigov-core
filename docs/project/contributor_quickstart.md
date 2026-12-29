# First contribution to AIGov Core

This guide is for the public [AIGov Core repository](https://github.com/AIGovDev/aigov-core). The default contribution target is `staging`; the hosted platform and commercial integration layers are separate. See [CONTRIBUTING](../../CONTRIBUTING.md) and [open-source scope](../../OPEN_SOURCE_SCOPE.md).

## 1. Pick a small task

- **No code:** [#598: independently reproduce the local evidence-verification fixture](https://github.com/AIGovDev/aigov-core/issues/598). Docker Compose v2, curl and Python 3; no hosted keys or model API.
- **Documentation:** [#143: synthetic evidence request/response](https://github.com/AIGovDev/aigov-core/issues/143) or [#139: offline audit export example](https://github.com/AIGovDev/aigov-core/issues/139).
- **Integration validation:** [Argo CD #612](https://github.com/AIGovDev/aigov-core/issues/612) or [Backstage #614](https://github.com/AIGovDev/aigov-core/issues/614). These require relevant domain experience and disposable environments.

- **No Rust or Docker, Python-only:** [reproduce the learned-monitoring comparison](https://github.com/AIGovDev/aigov-monitoring-enforcement-benchmark/tree/6338c277ebf30432a060028c1189a866ba9ee5fe) with the pinned README commands. Report any differences to that benchmark's repository. This is a toy experiment, not native Core.
- **No compiler, Linux x86-64:** use the [packaged offline verifier](https://github.com/AIGovDev/aigov-integrations/releases/tag/core-verifier-repro-a088a33) and measure the two synthetic intact/wrong-issuer cases as described in [#598](https://github.com/AIGovDev/aigov-core/issues/598#issuecomment-8144435535). Hash-only inspection is not execution.
- **Framework specialists:** find the native versions, test scope and limitations in the [integration catalog](https://github.com/AIGovDev/aigov-integrations/blob/057a43180bd27ca8014b43b4ffef562b8fc47eeb/COMPATIBILITY.md); propose one concrete additional test rather than duplicating an existing example.
- **More tasks by experience:** see the existing [contributor sprint #723](https://github.com/AIGovDev/aigov-core/issues/723).

Check the issue is open and unclaimed. Leave a short comment describing your intended approach if you plan to submit a change. Independent negative or inconclusive results are welcome. Never publish secrets, private data, or undisclosed vulnerabilities; see [SECURITY](../../SECURITY.md).

## 2. Fork and clone the public repo

Fork AIGovDev/aigov-core on GitHub, then replace YOUR-USERNAME below with your GitHub login.

```bash
git clone https://github.com/YOUR-USERNAME/aigov-core.git
cd aigov-core
git remote add upstream https://github.com/AIGovDev/aigov-core.git
git fetch upstream staging
git switch -c docs/my-first-contribution upstream/staging
```

For reproducibility-only work, follow the [pinned replication protocol](../research/independent-replication.md) rather than changing the code or treating the moving staging branch as a fixed reference.

## 3. Validate only the relevant scope

For Markdown, inspect changed links and run:

```bash
git diff --check
```

For Rust changes, from the repository root with the Rust toolchain installed:

```bash
cargo test --locked --manifest-path rust/Cargo.toml
```

If the task requires a live service, follow the [runtime quickstart](../quickstart-runtime.md). For existing Python reference tooling, use the [local development instructions](local_development.md). Do not extend product wrappers in Core as part of a first-contributor task.

Core-affecting PRs may require an artifact-bound audit report. Follow [contributor workflow](contributor_workflow.md) and run `make gate` when applicable. Explicitly identify skipped tests and their prerequisites; do not report skipped tests as passing.

## 4. Open a focused pull request

```bash
git add PATH-TO-CHANGED-FILE
git commit -m "docs: describe the focused change"
git push -u origin HEAD
```

Open the pull request from your fork to **AIGovDev/aigov-core:staging**. Link the issue, summarize the change and include the actual validation output. Preserve ledger integrity, tenant isolation, fail-closed behavior, and determinism.

External code contributors must accept the [applicable CLA](../community/cla.md). Read the agreement and follow the GitHub comment instructions; do not sign on another person's behalf. A reproducibility report as an issue comment is not a code pull request.

Maintainers review proposed changes before merge. No star, payment, or endorsement is required to contribute.
