"""Serve the evidence viewer and call a fixed, read-only MCP sample check."""

from __future__ import annotations

import json
import os
import subprocess
import threading
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles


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


def _mcp_exchange(requests: list[dict[str, Any]]) -> dict[int, dict[str, Any]]:
    """Run the bundled newline-delimited MCP stdio server with fixed JSON-RPC messages."""
    messages = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "aigov-evidence-viewer", "version": "1.0"},
            },
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        *requests,
    ]
    env = os.environ.copy()
    env["PYTHONPATH"] = str(APP_DIR / "python")
    try:
        proc = subprocess.run(
            ["python3", *SERVER_ARGS],
            cwd=APP_DIR,
            env=env,
            input="".join(json.dumps(item) + "\\n" for item in messages),
            capture_output=True,
            text=True,
            timeout=45,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError("The bundled AIGov MCP subprocess could not complete.") from exc

    if proc.returncode != 0:
        raise RuntimeError("The bundled AIGov MCP subprocess exited unsuccessfully.")
    responses: dict[int, dict[str, Any]] = {}
    for line in proc.stdout.splitlines():
        try:
            response = json.loads(line)
        except json.JSONDecodeError as exc:
            raise RuntimeError("The MCP subprocess emitted invalid JSON-RPC.") from exc
        if isinstance(response, dict) and isinstance(response.get("id"), int):
            if "error" in response:
                raise RuntimeError("The MCP subprocess rejected a JSON-RPC request.")
            result = response.get("result")
            if isinstance(result, dict):
                responses[response["id"]] = result
    expected_ids = {item["id"] for item in requests if "id" in item}
    if not expected_ids.issubset(responses):
        raise RuntimeError("The MCP subprocess omitted a requested JSON-RPC response.")
    return responses


def _tool_payload(result: dict[str, Any]) -> dict[str, Any]:
    content = result.get("content")
    if not isinstance(content, list):
        raise RuntimeError("The MCP tool returned an unexpected result.")
    for item in content:
        if isinstance(item, dict) and item.get("type") == "text":
            try:
                payload = json.loads(item.get("text", ""))
            except (TypeError, json.JSONDecodeError) as exc:
                raise RuntimeError("The MCP tool returned invalid JSON text.") from exc
            if isinstance(payload, dict):
                return payload
    raise RuntimeError("The MCP tool did not return a JSON result.")


def _tool_call(request_id: int, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    }


def _call_fixed_sample() -> dict[str, Any]:
    """Start the actual bundled MCP server and call only fixed read-only tools."""
    if not (APP_DIR / "mcp/aigov_mcp_server.py").is_file():
        raise RuntimeError("The bundled AIGov MCP server is missing.")
    if not (APP_DIR / SAMPLE_PATH).is_file():
        raise RuntimeError("The bundled synthetic evidence-pack sample is missing.")

    responses = _mcp_exchange(
        [
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            _tool_call(3, "installation_check", {}),
            _tool_call(
                4,
                "aigov_verify_evidence_pack",
                {"path": SAMPLE_PATH},
            ),
        ]
    )
    tools = responses[2].get("tools", [])
    names = {tool.get("name") for tool in tools if isinstance(tool, dict)}
    if not {"installation_check", "aigov_verify_evidence_pack"}.issubset(names):
        raise RuntimeError("The expected read-only AIGov MCP tools were not advertised.")

    installation = _tool_payload(responses[3])
    verification = _tool_payload(responses[4])
    if installation.get("ok") is not True:
        raise RuntimeError("AIGov MCP installation_check did not report a full repository.")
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
        "tool_access": verification.get("aigov_access"),
        "sample": SAMPLE_PATH,
        "validation": validation,
        "duration_ms": verification.get("duration_ms"),
    }


@app.get("/api/mcp/health")
def mcp_health() -> dict[str, Any]:
    """Confirm a fresh MCP stdio handshake and server tool discovery."""
    try:
        with _MCP_LOCK:
            responses = _mcp_exchange(
                [{"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}]
            )
        names = sorted(
            tool["name"]
            for tool in responses[2].get("tools", [])
            if isinstance(tool, dict) and isinstance(tool.get("name"), str)
        )
        required = {"installation_check", "aigov_verify_evidence_pack"}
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
