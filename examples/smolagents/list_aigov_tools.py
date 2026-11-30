"""Discover and call AIGov Core's local stdio MCP tools with smolagents.

Run from the root of a full AIGov Core checkout after installing:
    python -m pip install "smolagents[mcp]"
"""
from pprint import pprint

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

        # Read-only call verifies both transport and tool invocation.
        check = next(tool for tool in tools if tool.name == "installation_check")
        pprint(check())


if __name__ == "__main__":
    main()
