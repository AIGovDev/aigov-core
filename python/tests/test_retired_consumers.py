"""Retired consumers cannot run their obsolete authorization path (row 19, explicit retirement).

Each file below is a historical consumer of the retired approval or authorization contract. Its retirement guard runs before any import,
network client or Core call. The test runs every file in a subprocess and requires the guard's message and a non-zero exit. A file that
loses its guard, or a new file that the list does not name, fails the test.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

# Python consumers: the earlier "UNAVAILABLE under the hybrid authorization contract" guards and the guards added for the generic
# human_approved demonstrations ("RETIRED (not migrated)").
RETIRED_PYTHON = [
    "examples/authorization-quickstart/run.py",
    "examples/integrations/langgraph/run_demo.py",
    "examples/integrations/pydantic-ai/pydantic_ai_live.py",
    "examples/integrations/kubernetes-runtime-image/run_demo.py",
    "examples/integrations/huggingface/smolagents_live.py",
    "examples/agent-reference/negative_controls.py",
    "examples/agent-reference/aigov_agent_reference/trusted_scenarios.py",
    "examples/agent-reference/aigov_agent_reference/trusted_benchmark.py",
    "examples/customer-pilot/pilot_report.py",
    "examples/customer-pilot/pilot_workflow.py",
    "examples/demo_aigov.py",
    "examples/openai-runtime-audit/run_openai_runtime_audit.py",
    "examples/human-approval-runtime/run_human_approval.py",
    "examples/reconstructible-agent-demo/run_demo.py",
]
RETIRED_SHELL = ["examples/talk-demo/02-approve-and-promote.sh"]
MARKERS = ("unavailable under the hybrid authorization contract", "retired (not migrated)")


def _env() -> dict[str, str]:
    # Point any client at an unreachable port: a consumer that reached the network would fail differently from the guard.
    env = {k: v for k, v in os.environ.items() if not k.startswith("AIGOV_")}
    env.update({"AIGOV_AUDIT_BASE_URL": "http://127.0.0.1:9", "AIGOV_API_KEY": "retired-check"})
    return env


@pytest.mark.parametrize("rel", RETIRED_PYTHON)
def test_retired_python_consumer_stops_at_its_guard(rel: str) -> None:
    path = ROOT / rel
    assert path.is_file(), f"listed retired consumer is missing: {rel}"
    proc = subprocess.run([sys.executable, str(path)], cwd=ROOT, env=_env(), capture_output=True, text=True, timeout=60)
    output = proc.stdout + proc.stderr
    assert proc.returncode != 0, (rel, output[-400:])
    assert any(m in output.lower() for m in MARKERS), (rel, output[-400:])


@pytest.mark.parametrize("rel", RETIRED_SHELL)
def test_retired_shell_consumer_stops_at_its_guard(rel: str) -> None:
    path = ROOT / rel
    assert path.is_file(), f"listed retired consumer is missing: {rel}"
    proc = subprocess.run(["bash", str(path)], cwd=ROOT, env=_env(), capture_output=True, text=True, timeout=60)
    assert proc.returncode != 0
    assert "retired (not migrated)" in (proc.stdout + proc.stderr).lower()


def test_the_retired_list_is_complete_for_the_generic_approval_submitters() -> None:
    """Every consumer that submits a generic human_approved event to Core is on the list. Offline fixture writers and verifiers are not."""
    submitters = []
    for base in ("examples", "scripts"):
        for path in (ROOT / base).rglob("*.py"):
            text = path.read_text(encoding="utf-8", errors="ignore")
            if '"human_approved"' in text and any(t in text for t in ("submit_event(", "CoreClient(", "AIGovClient(")):
                submitters.append(path.relative_to(ROOT).as_posix())
    unlisted = sorted(set(submitters) - set(RETIRED_PYTHON))
    assert unlisted == [], f"submitters of the generic approval event that are not retired: {unlisted}"
