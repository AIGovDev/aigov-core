from __future__ import annotations

import base64
import importlib.util
import io
import json
import os
import subprocess
import sys
from enum import Enum
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "aigov_mcp_server_under_test", REPO_ROOT / "mcp" / "aigov_mcp_server.py"
)
assert SPEC is not None and SPEC.loader is not None
mcp = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = mcp
SPEC.loader.exec_module(mcp)


TOOL = "aigov_generate_audit_report_template"


class Decision(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    INDETERMINATE = "INDETERMINATE"


def _configure(monkeypatch: pytest.MonkeyPatch) -> None:
    """A fully configured environment, including the retired public key. Governed writes must be refused anyway."""
    monkeypatch.setenv("AIGOV_RUNTIME_AUTH_URL", "https://core.example")
    monkeypatch.setenv("AIGOV_AGENT_API_KEY", "agent-secret")
    monkeypatch.setenv("AIGOV_EXECUTOR_API_KEY", "executor-secret")
    monkeypatch.setenv(
        "AIGOV_EXECUTION_AUTH_PUBLIC_KEY_B64", base64.b64encode(b"p" * 32).decode()
    )
    monkeypatch.setenv("AIGOV_EXECUTOR_AUDIENCE", "mcp-executor")
    monkeypatch.setenv("AIGOV_EXECUTOR_STORE_PATH", "/tmp/aigov-executor.sqlite")


def _no_core_contact(monkeypatch: pytest.MonkeyPatch) -> Mock:
    """Any attempt to reach Core or the trusted SDK fails the test."""
    forbidden = Mock(side_effect=AssertionError("the server contacted Core or the trusted SDK"))
    monkeypatch.setattr(mcp, "_trusted_sdk", forbidden, raising=False)
    monkeypatch.setattr(mcp, "CoreClient", forbidden, raising=False)
    return forbidden


def test_the_trusted_bridge_and_the_retired_key_are_gone_from_the_server():
    assert not hasattr(mcp, "_trusted_sdk")
    assert not hasattr(mcp, "_trusted_runtime_config")
    source = (REPO_ROOT / "mcp" / "aigov_mcp_server.py").read_text(encoding="utf-8")
    assert "AIGOV_EXECUTION_AUTH_PUBLIC_KEY_B64" not in source
    assert "submit_write" not in source and "approval_event_id" not in source


def test_a_governed_write_is_refused_even_when_fully_configured_and_writes_nothing(monkeypatch):
    _configure(monkeypatch)
    _no_core_contact(monkeypatch)
    writer = Mock()
    monkeypatch.setattr(mcp, "tool_aigov_generate_audit_report_template", writer)

    result = mcp._execute_approved_template({"stem": "approved", "force": True})

    assert result["ok"] is False
    assert result["error"] == "governed_write_unavailable"
    assert result["reason"] == "core_authorizes_model_promoted_only"
    writer.assert_not_called()


def test_an_approval_request_is_refused_so_no_approval_is_invited_for_an_unauthorizable_write(monkeypatch):
    _configure(monkeypatch)
    _no_core_contact(monkeypatch)

    result = mcp._request_template_approval({"stem": "approved", "force": False})

    assert result["ok"] is False
    assert result["error"] == "governed_write_unavailable"


def test_a_malformed_write_is_rejected_with_its_own_error_before_the_refusal(monkeypatch):
    _configure(monkeypatch)
    _no_core_contact(monkeypatch)

    empty = mcp._execute_approved_template({"stem": "   ", "force": False})
    bad_force = mcp._execute_approved_template({"stem": "ok", "force": "yes"})

    assert empty["error"] == "invalid_write_arguments"
    assert bad_force["error"] == "invalid_write_arguments"


def test_the_refusal_needs_no_retired_key_or_approval_event(monkeypatch):
    for name in (
        "AIGOV_RUNTIME_AUTH_URL",
        "AIGOV_AGENT_API_KEY",
        "AIGOV_EXECUTOR_API_KEY",
        "AIGOV_EXECUTION_AUTH_PUBLIC_KEY_B64",
        "AIGOV_EXECUTOR_AUDIENCE",
        "AIGOV_EXECUTOR_STORE_PATH",
    ):
        monkeypatch.delenv(name, raising=False)

    result = mcp._execute_approved_template({"stem": "approved", "force": False, "approval_event_id": "x"})

    assert result["error"] == "governed_write_unavailable"


def test_stem_normalisation_is_the_validator_for_every_write_request():
    assert mcp._template_arguments({"stem": "../Brand Review", "force": False}) == {
        "stem": "---brand-review",
        "force": False,
    }
    with pytest.raises(ValueError):
        mcp._template_arguments({"stem": "   "})
    with pytest.raises(TypeError):
        mcp._template_arguments({"stem": "ok", "force": "yes"})


def test_dispatch_routes_dry_run_locally_and_a_real_write_to_the_refusal(monkeypatch):
    local = Mock(return_value={"ok": True, "wrote_file": False})
    refused = Mock(return_value={"ok": False, "error": "governed_write_unavailable"})
    monkeypatch.setattr(mcp, "tool_aigov_generate_audit_report_template", local)
    monkeypatch.setattr(mcp, "_execute_approved_template", refused)

    preview = mcp._dispatch_tool(TOOL, {"stem": "preview", "force": False, "dry_run": True})
    result = mcp._dispatch_tool(TOOL, {"stem": "approved", "force": False, "dry_run": False})

    local.assert_called_once_with(stem="preview", force=False, dry_run=True)
    refused.assert_called_once()
    assert preview["wrote_file"] is False
    assert result["error"] == "governed_write_unavailable"


def test_create_is_exclusive_and_force_overwrite_is_atomic(monkeypatch, tmp_path):
    monkeypatch.setattr(mcp, "REPO_ROOT", tmp_path)
    created = mcp.tool_aigov_generate_audit_report_template(
        stem="concurrent", force=False, dry_run=False
    )
    path = tmp_path / "docs" / "reports" / "concurrent.md"
    original = path.read_text(encoding="utf-8")

    duplicate = mcp.tool_aigov_generate_audit_report_template(
        stem="concurrent", force=False, dry_run=False
    )
    overwritten = mcp.tool_aigov_generate_audit_report_template(
        stem="concurrent", force=True, dry_run=False
    )

    assert created["wrote_file"] is True
    assert duplicate["error"] == "file_exists"
    assert path.read_text(encoding="utf-8") == original
    assert overwritten["wrote_file"] is True
    assert not list(path.parent.glob(".concurrent-*.tmp"))


def test_report_directory_symlink_cannot_escape_repository(monkeypatch, tmp_path):
    repo = tmp_path / "repo"
    outside = tmp_path / "outside"
    (repo / "docs").mkdir(parents=True)
    outside.mkdir()
    (repo / "docs" / "reports").symlink_to(outside, target_is_directory=True)
    monkeypatch.setattr(mcp, "REPO_ROOT", repo)

    result = mcp.tool_aigov_generate_audit_report_template(
        stem="escape", force=True, dry_run=False
    )

    assert result["error"] == "report_directory_outside_repository"
    assert not (outside / "escape.md").exists()


def test_cli_real_write_is_refused_and_writes_nothing(monkeypatch):
    direct_writer = Mock()
    stdout = io.StringIO()
    monkeypatch.setattr(mcp, "tool_aigov_generate_audit_report_template", direct_writer)
    monkeypatch.setattr(mcp.sys, "stdout", stdout)

    code = mcp.main(["aigov-generate-audit-report-template", "--stem", "blocked"])

    assert code == 1
    direct_writer.assert_not_called()
    assert json.loads(stdout.getvalue())["error"] == "governed_write_unavailable"


def test_stdio_accepts_only_listed_tools_and_rejects_malformed_params():
    def call(identifier, name, arguments=None):
        params = {"name": name}
        if arguments is not None:
            params["arguments"] = arguments
        return {
            "jsonrpc": "2.0",
            "id": identifier,
            "method": "tools/call",
            "params": params,
        }

    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        call(2, "aigov_check", {"pytest_args": []}),
        call(3, "aigov_make_gate", {}),
        call(4, "not_a_tool", {}),
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": []},
        call(6, 12, {}),
        call(7, "installation_check", ["invalid"]),
        call(8, "installation_check", {}),
        call(9, "aigov_gate_reports", {}),
        call(
            10,
            "aigov_verify_evidence_pack",
            {"path": "examples/standards/governance_evidence_pack.valid.json"},
        ),
        call(11, TOOL, {"stem": "boundary-check-preview", "dry_run": True}),
        call(12, "aigov_request_audit_template_approval", {"stem": "preview"}),
    ]
    # Supply no production credentials. Approval must fail locally before
    # constructing a network client; only local fixture/read-only calls run.
    env = {
        key: value for key, value in os.environ.items() if not key.startswith("AIGOV_")
    }
    env["AIGOV_RUNTIME_AUTH_URL"] = ""
    result = subprocess.run(
        [sys.executable, str(REPO_ROOT / "mcp/aigov_mcp_server.py"), "mcp-stdio"],
        cwd=REPO_ROOT,
        env=env,
        input="".join(json.dumps(r) + "\n" for r in requests),
        text=True,
        capture_output=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    responses = {
        message["id"]: message
        for message in map(json.loads, result.stdout.splitlines())
    }
    assert set(responses) == set(range(1, 13))
    assert {spec["name"] for spec in responses[1]["result"]["tools"]} == {
        "installation_check",
        "aigov_gate_reports",
        "aigov_verify_evidence_pack",
        "aigov_request_audit_template_approval",
        TOOL,
    }

    def body(identifier):
        return json.loads(responses[identifier]["result"]["content"][0]["text"])

    for identifier in (2, 3, 4):
        assert responses[identifier]["result"]["isError"]
        assert body(identifier)["error"] == "unknown_tool"
    for identifier in (5, 6, 7):
        assert responses[identifier]["error"]["code"] == -32602
    for identifier in (8, 9, 10, 11):
        assert body(identifier)["ok"], body(identifier)
    assert body(11)["wrote_file"] is False
    assert body(12)["error"] == "governed_write_unavailable"  # a real write over stdio is refused before any Core request


def test_developer_commands_remain_available_via_cli(monkeypatch):
    check = Mock(return_value={"ok": True})
    gate = Mock(return_value={"ok": True})
    monkeypatch.setattr(mcp, "tool_aigov_check", check)
    monkeypatch.setattr(mcp, "tool_aigov_make_gate", gate)
    monkeypatch.setattr(mcp.sys, "stdout", io.StringIO())
    assert mcp.main(["aigov-check", "tests/test_sample.py"]) == 0
    check.assert_called_once_with(["tests/test_sample.py"])
    assert mcp.main(["aigov-make-gate"]) == 0
    gate.assert_called_once_with()


def test_mcp_child_does_not_inherit_credentials_or_python_hooks(monkeypatch, tmp_path):
    for name in (
        "AIGOV_AGENT_API_KEY",
        "AIGOV_EXECUTOR_API_KEY",
        "AIGOV_API_KEY",
        "OTHER_PROVIDER_TOKEN",
        "PYTHONPATH",
        "HTTP_PROXY",
    ):
        monkeypatch.setenv(name, "synthetic-placeholder")
    probe = (
        "import os; print(any(k in os.environ for k in "
        "('AIGOV_AGENT_API_KEY','AIGOV_EXECUTOR_API_KEY','AIGOV_API_KEY',"
        "'OTHER_PROVIDER_TOKEN','PYTHONPATH','HTTP_PROXY')))"
    )
    body = mcp._run_mcp_subprocess(
        [sys.executable, "-c", probe], cwd=tmp_path, timeout_s=5
    )
    assert body["ok"]
    assert body["stdout"].strip() == "False"
    assert body["stderr"] == ""


def test_mcp_child_caps_both_output_streams_and_fails_closed(monkeypatch, tmp_path):
    monkeypatch.setattr(mcp, "_STDIO_MAX_CHARS", 1024)
    probe = "import sys; sys.stdout.write('a'*8192); sys.stderr.write('b'*8192)"
    body = mcp._run_mcp_subprocess(
        [sys.executable, "-c", probe], cwd=tmp_path, timeout_s=5
    )
    assert body["ok"] is False
    assert body["error"] == "output_too_large"
    assert body["stdout"] == "a" * 1024
    assert body["stderr"] == "b" * 1024
    assert body["stdout_truncated"] and body["stderr_truncated"]


def test_mcp_child_times_out_without_waiting_for_normal_exit(tmp_path):
    body = mcp._run_mcp_subprocess(
        [sys.executable, "-c", "import time; time.sleep(20)"],
        cwd=tmp_path,
        timeout_s=0.1,
    )
    assert body["ok"] is False
    assert body["error"] == "timeout"
    assert body["duration_ms"] < 5000
