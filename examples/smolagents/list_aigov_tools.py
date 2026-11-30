"""List the tools exposed by the local AIGov Core stdio MCP server.

Run from the root of a full AIGov Core checkout after installing:
    python -m pip install "smolagents[mcp]"
"""
from mcp import StdioServerParameters
from smolagents import MCPClient


def main() -> None:
    server = StdioServerParameters(
        command="python3",
        args=["mcp/aigov_mcp_server.py", "mcp-stdio"],
    )
    with MCPClient(server, structured_output=True) as tools:
        for tool in tools:
            print(f"{tool.name}: {tool.description}")


if __name__ == "__main__":
    main()
