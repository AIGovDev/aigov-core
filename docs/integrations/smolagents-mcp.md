# smolagents + AIGov Core MCP

AIGov Core exposes a local stdio MCP server. Hugging Face smolagents can connect to stdio MCP servers with its optional `mcp` extra. This example connects to the repository's server and lists the tools exposed in the current checkout; it does not start an agent model or send data to a hosted service.

## Requirements

- Python 3.10+
- A local clone of the complete AIGov Core repository
- `smolagents` with its MCP extra

From the repository root:

```bash
python -m pip install "smolagents[mcp]"
```

## Verify the MCP connection

Save this as `examples/smolagents/list_aigov_tools.py` in the repository root and run it from that root:

```python
from mcp import StdioServerParameters
from smolagents import MCPClient

server = StdioServerParameters(
    command="python3",
    args=["mcp/aigov_mcp_server.py", "mcp-stdio"],
)

with MCPClient(server, structured_output=True) as tools:
    for tool in tools:
        print(f"{tool.name}: {tool.description}")
```

The stdio process runs locally. Keep the current working directory at the AIGov Core repository root because the server resolves its files relative to the checkout.

## Add tools to an agent

Once you have configured a smolagents model, pass an explicit allowlist to the agent. The MCP server currently exposes a write-capable audit-report-template tool as well as read-only tools. The allowlist below intentionally excludes the write-capable tool:

```python
from mcp import StdioServerParameters
from smolagents import CodeAgent, MCPClient

server = StdioServerParameters(
    command="python3",
    args=["mcp/aigov_mcp_server.py", "mcp-stdio"],
)
read_only_names = {
    "installation_check",
    "govai_gate_reports",
    "govai_verify_evidence_pack",
    "govai_check",
    "govai_make_gate",
}

with MCPClient(server, structured_output=True) as tools:
    safe_tools = [tool for tool in tools if tool.name in read_only_names]
    agent = CodeAgent(tools=safe_tools, model=model)
    result = agent.run(
        "Use installation_check to report whether this workspace has the full "
        "AIGov Core checkout and list any missing local components."
    )
    print(result)
```

Define `model` using the smolagents model provider appropriate for your environment. The model's own service may receive the prompt and tool results; review its data handling before using private repository content.

## Scope and limitations

- The AIGov MCP server is a local stdio bridge, not a hosted or remote MCP endpoint.
- Tool behavior is limited to the commands documented by the checked-out AIGov Core version.
- `govai_generate_audit_report_template` writes a file when invoked without `dry_run=True`; do not expose it to an agent unless that write behavior is intended.
- This example demonstrates the smolagents MCP client interface. It does not claim that AIGov Core makes legal-compliance determinations.
