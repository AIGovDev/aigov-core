---
title: AIGov Core Evidence Viewer
sdk: docker
app_port: 7860
license: agpl-3.0
short_description: AIGov evidence viewer with read-only MCP sample check.
tags:
  - ai-governance
  - audit
  - evidence
  - mcp
---

# AIGov Core evidence viewer

A public viewer for synthetic AIGov evidence plus one live, read-only MCP demonstration. The Docker app serves the canonical browser viewer and starts the bundled AIGov stdio MCP server when the sample-verification button is used.

**Open the public Space:** https://huggingface.co/spaces/MonikaDvorackova/aigov-core-evidence-viewer

## Try the viewer

1. Open the public Space.
2. Enter `sample-evidence-export.json` in the same-origin path field and select **Load path**.
3. Inspect the recorded `VALID` label and the browser-recomputed one-record hash chain.
4. Select **Verify bundled sample through AIGov MCP** to start a new MCP stdio process, discover the required read-only tools, and validate the bundled governance-evidence-pack sample.

The export label is synthetic fixture data, not a result produced by a live policy evaluation. The MCP request validates a separate bundled evidence-pack JSON using AIGov Core's actual `aigov_verify_evidence_pack` tool. Its successful result means that the sample conforms to the checked-in evidence-pack validator.

## Privacy and execution scope

The file picker reads a user-selected export in the browser tab; that file is not sent to the server. The MCP button sends no user data: it invokes the server only on the fixed synthetic file bundled with the Space. The app does not accept a path, tool name, or arbitrary MCP arguments from the browser.

The Space starts the AIGov MCP server as a local stdio subprocess in its own container. This is a live MCP transport and tool call, not a connection to a separately hosted AIGov service, a live LLM, or a live action gateway. The MCP server advertises other repository tools, including a write-capable tool, but the web endpoint exposes only the fixed read-only sample verification path.

Do not upload confidential evidence to this hosted Space. Use synthetic or public demo exports only.

## What the viewer verifies

The browser viewer recomputes each included record hash using SHA-256 over `prev_hash + newline + event_json`, checks links from `GENESIS`, and compares the final hash to the export's declared chain head. A passing result establishes internal consistency against the supplied chain head. It does **not** establish signer identity, that an AI action occurred, a trusted chain head, or legal compliance. The viewer does not verify signed export bundles and is not a production verifier.

## Reproduce the MCP demo locally

From the repository root, install the optional client and run the existing bridge:

```bash
python -m pip install "smolagents[mcp]==1.26.0"
python examples/smolagents/list_aigov_tools.py
```

The Space packages the repository's `mcp/aigov_mcp_server.py`, Python validation package, and one synthetic fixture. Its [Dockerfile](https://github.com/AIGovDev/aigov-core/blob/staging/spaces/aigov-core-evidence-viewer/Dockerfile) runs a smoke call during the GitHub Actions sync workflow before upload.

## Source and deployment

The canonical browser viewer is [`examples/reconstructible-agent-demo/viewer/index.html`](https://github.com/AIGovDev/aigov-core/blob/staging/examples/reconstructible-agent-demo/viewer/index.html). The MCP server and integration example are in [`mcp/`](https://github.com/AIGovDev/aigov-core/tree/staging/mcp) and [`examples/smolagents/`](https://github.com/AIGovDev/aigov-core/tree/staging/examples/smolagents).

The GitHub Actions workflow uses a repository-scoped Hugging Face OIDC publisher, not a long-lived `HF_TOKEN` secret. Its claims are restricted to repository `AIGovDev/aigov-core`, branch `staging`, workflow `.github/workflows/sync-huggingface-space.yml`, and Space `MonikaDvorackova/aigov-core-evidence-viewer`.
