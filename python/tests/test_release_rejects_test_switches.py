"""The release Core refuses to start when a test-only switch is set. It does not run in test mode, and the staging exception of the
fault-injection build cannot be reached from a release binary.

Uses the release binary (rust/target/release/aigov_audit). Skipped when it has not been built.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from test_crash_consistency_core import free_port

RELEASE = Path(__file__).resolve().parents[2] / "rust" / "target" / "release" / "aigov_audit"
pytestmark = pytest.mark.skipif(not RELEASE.exists(), reason="release binary not built")


def _start(extra: dict) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if not k.startswith("AIGOV_TEST_")}
    env.update({"AIGOV_ENVIRONMENT": "staging", "AIGOV_BIND": f"127.0.0.1:{free_port()}"})
    env.update(extra)
    return subprocess.run([str(RELEASE)], env=env, capture_output=True, text=True, timeout=20)


@pytest.mark.parametrize("extra", [
    {"AIGOV_TEST_FAULT_INJECTION": "1"},
    {"AIGOV_TEST_FAULT_INJECTION": "1", "AIGOV_TEST_CRASH_AT": "policy_before_anchor_write"},
    {"AIGOV_TEST_CRASH_AT": "policy_after_commit_before_return"},
    {"AIGOV_TEST_FAULT_INJECTION": "1", "AIGOV_TEST_FAULT_ALLOW_ENV": "staging"},
])
def test_release_refuses_to_start_with_any_test_switch(extra):
    out = _start(extra)
    text = out.stdout + out.stderr
    assert out.returncode != 0, text
    assert "fault-injection" in text or "refusing to start" in text, text
    assert out.returncode != 137, "a release binary must not exit as a crash point"
