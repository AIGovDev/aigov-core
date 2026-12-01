# Hugging Face Space MCP verifier tool-name correction

## Scope

Correct the hosted Evidence Viewer’s read-only sample verification path to call the tool name actually advertised by `mcp/aigov_mcp_server.py`: `aigov_verify_evidence_pack`. The app uses a local stdio MCP subprocess in its own Space container and validates only one bundled synthetic evidence pack.

## Risk assessment

The HTTP handler accepts no tool name, file path, or arbitrary MCP arguments. The selected user file remains browser-local. The MCP server advertises other tools, including a write-capable tool, but the app does not expose them. Deployment remains gated by a CI smoke test before the OIDC upload workflow publishes the Space. No persistent Hub token is used.

## Evaluation gate

The first post-merge deployment workflow (run 46582445049) correctly failed before upload because the app expected a tool name with the retired prefix (`<retired>_verify_evidence_pack`, which does not exist). This change aligns the app, packaging checker, test, and instructions to the MCP server’s actual advertised `aigov_verify_evidence_pack` name. The corrected CI and deployment results remain pending.

## Human approval gate

Changes are submitted in PR #560 for repository review. Merge is required before the staging OIDC workflow can publish the corrected Space.

## Limitations

This demonstrates a live stdio MCP handshake and fixed read-only sample validation within the Space container. It does not connect to a separately hosted Core service, execute an agent or external action, validate user-uploaded evidence on the server, or establish legal compliance, signer identity, or a trusted chain head.
