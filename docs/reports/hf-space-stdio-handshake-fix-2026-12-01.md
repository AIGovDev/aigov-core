# Hugging Face Space MCP stdio handshake correction

## Scope

Replace the Hugging Face Space's MCP client wrapper with a small newline-delimited JSON-RPC client for the repository's existing stdio MCP server. The Space still starts the checked-in server process and invokes only `installation_check` and `aigov_verify_evidence_pack` on a fixed bundled synthetic evidence pack.

## Risk assessment

The HTTP handler accepts no tool name, file path, or arbitrary MCP arguments. The selected user file remains browser-local. The subprocess is started with a fixed executable and argument list, fixed working directory, bounded 45-second timeout, and a repository-local Python import path. The MCP server advertises other tools, including a write-capable tool, but the web app exposes only fixed read-only calls.

## Evaluation gate

Two staging OIDC sync attempts failed during MCP handshake before upload (runs 46582445049 and 46583777997). CI logs showed the Space health endpoint returned its sanitized HTTP 503. This change uses the MCP server's checked-in newline-delimited JSON-RPC protocol directly and adds the expected protocol method strings to the package safety checker. New CI and deployment results remain pending.

## Human approval gate

Changes are submitted in PR #561 for repository review. Merge is required before the staging OIDC workflow can publish the corrected Space.

## Limitations

This demonstrates a live stdio MCP handshake and fixed read-only sample validation within the Space container. It does not connect to a separately hosted Core service, execute an agent or external action, validate user-uploaded evidence on the server, or establish legal compliance, signer identity, or a trusted chain head.
