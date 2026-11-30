"""Serve the static viewer and expose one fixed, read-only MCP demo call."""

from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from mcp import StdioServerParameters
from smolagents import MCPClient


APP_DIR = Path(__file__).resolve().parent
SAMPLE_PATH = "examples/standards/governance_evidence_pack.valid.json"
SERVER_ARGS = ["mcp/aigov_mcp_server.py", "mcp-stdio"]
_MCP_LOCK = threading.Lock()

app = FastAPI(
    title="AIGov Core Evidence Viewer",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)


def _call_fixed_sample() -> dict[str, Any]:
    """Start the bundled AIGov MCP server and call only fixed read-only tools."""
    if not (APP_DIR / "mcp/aigov_mcp_server.py").is_file():
        raise RuntimeError("The bundled AIGov MCP server is missing.")
    if not (APP_DIR / SAMPLE_PATH).is_file():
        raise RuntimeError("The bundled synthetic evidence-pack sample is missing.")

    server = StdioServerParameters(command="python3", args=SERVER_ARGS)
    with MCPClient(server, structured_output=True) as tools:
        allowlisted = {
            tool.name: tool
            for tool in tools
            if tool.name in {"installation_check", "govai_verify_evidence_pack"}
        }
        if set(allowlisted) != {"installation_check", "govai_verify_evidence_pack"}:
            raise RuntimeError("The expected read-only AIGov MCP tools were not advertised.")

        installation = allowlisted["installation_check"]()
        if not isinstance(installation, dict) or installation.get("ok") is not True:
            raise RuntimeError("AIGov MCP installation_check did not report a full repository.")

        verification = allowlisted["govai_verify_evidence_pack"](path=SAMPLE_PATH)

    if not isinstance(verification, dict):
        raise RuntimeError("AIGov MCP returned an unexpected evidence-pack result.")
    stdout = verification.get("stdout", "")
    try:
        validation = json.loads(stdout)
    except (TypeError, json.JSONDecodeError):
        validation = {"raw_stdout": str(stdout)}
    return {
        "ok": verification.get("ok") is True and validation.get("ok") is True,
        "mcp_transport": "stdio",
        "server_process": "started for this request",
        "installation_check": {
            "ok": installation.get("ok"),
            "installation_mode": installation.get("installation_mode"),
            "checks": installation.get("checks"),
        },
        "tool": verification.get("tool"),
        "tool_access": verification.get("govai_access"),
        "sample": SAMPLE_PATH,
        "validation": validation,
        "duration_ms": verification.get("duration_ms"),
    }


@app.get("/api/mcp/health")
def mcp_health() -> dict[str, Any]:
    """Confirm a fresh MCP handshake and server tool discovery."""
    try:
        with _MCP_LOCK:
            server = StdioServerParameters(command="python3", args=SERVER_ARGS)
            with MCPClient(server, structured_output=True) as tools:
                names = sorted(tool.name for tool in tools)
                required = {"installation_check", "govai_verify_evidence_pack"}
                return {
                    "ok": required.issubset(names),
                    "transport": "stdio",
                    "discovered_tools": names,
                    "read_only_demo_tools": sorted(required),
                }
    except Exception as exc:  # noqa: BLE001 - return a sanitized demo error.
        raise HTTPException(status_code=503, detail="AIGov MCP handshake failed.") from exc


@app.post("/api/mcp/verify-sample")
def verify_sample() -> dict[str, Any]:
    """Invoke the real MCP server on one bundled synthetic fixture only."""
    try:
        with _MCP_LOCK:
            return _call_fixed_sample()
    except Exception as exc:  # noqa: BLE001 - keep internal paths and tracebacks private.
        raise HTTPException(status_code=503, detail="AIGov MCP sample verification failed.") from exc


@app.get("/", include_in_schema=False)
def viewer() -> FileResponse:
    return FileResponse(APP_DIR / "index.html")


app.mount("/", StaticFiles(directory=APP_DIR, html=True), name="viewer-assets")
