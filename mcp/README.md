# AIGov local MCP bridge

Real writes to `aigov_generate_audit_report_template` require the existing trusted Core execution protocol and a distinct human approval. Use `aigov_request_audit_template_approval` to record a request, obtain approval through a separately authenticated approver, then submit the original binding fields to the write tool. The local preview path (`dry_run=true`) remains side-effect-free. Configure separate agent and executor credentials, a pinned authorization public key, audience, and pre-migrated executor store through the process environment; see [`docs/runtime/mcp-preexecution-authorization.md`](../docs/runtime/mcp-preexecution-authorization.md).

## Direct stdio (recommended)

From the repository root:

```bash
python3 mcp/aigov_mcp_server.py mcp-stdio
```

Cursor `mcp.json` example:

```json
{
  "mcpServers": {
    "aigov-local": {
      "command": "python3",
      "args": ["mcp/aigov_mcp_server.py", "mcp-stdio"]
    }
  }
}
```

## Optional shell wrapper

`mcp/run_aigov_mcp_stdio.sh` resolves the repo root and `exec`s the Python server with **no stdout capture**:

```json
{
  "mcpServers": {
    "aigov-local": {
      "command": "bash",
      "args": ["mcp/run_aigov_mcp_stdio.sh"]
    }
  }
}
```

### Wrapper rules

- **Never** `tee`, redirect, or log MCP **stdout** (including to `/tmp`). Cursor reads JSON-RPC only from stdout.
- **Never** print banners or debug lines to stdout in `mcp-stdio` mode.
- Diagnostics may go to **stderr** only (`aigov_mcp_server.py` already does this).
- Do not commit user-specific `~/.cursor/mcp.json` files; copy patterns from `.cursor/mcp.json.example` or `.cursor-plugin/examples/local-config.json`.

## Silent MCP notifications

The stdio server accepts these notifications with **no JSON-RPC response**:

- `notifications/initialized`
- `initialized`
- `notifications/cancelled`

## Local subprocess boundary

MCP calls accept only the tools returned by `tools/list`. The developer
commands `aigov-check` (pytest) and `aigov-make-gate` (make) remain
available through the explicit local CLI, not through MCP.

The two local MCP subprocess checks use fixed commands, a narrow environment
allowlist (PATH, locale, system and temporary-directory variables), no stdin,
and a bounded capture of 256 KiB per output stream. Oversized or incomplete
output fails the check; provider keys and arbitrary inherited variables are
not passed to these subprocesses. The direct developer CLI intentionally
retains its existing environment and command behavior.

This is not an OS sandbox: the bridge and its local checks run as the user
and assume a trusted checkout and interpreter. Subprocess output may include
workspace information. Run the bridge with least-privileged workspace access,
and treat results as untrusted data rather than instructions. Governed
approval and execution continue to use their separate configured credentials
inside the bridge itself.
