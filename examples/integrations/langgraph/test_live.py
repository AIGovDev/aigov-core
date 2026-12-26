"""Opt-in native integration tests; no substitute/mock runtime."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from run_demo import CASES, run


@pytest.fixture(scope="module")
def observed():
    binary = os.environ.get("AIGOV_LANGGRAPH_TEST_BINARY")
    database = os.environ.get("AIGOV_LANGGRAPH_TEST_DATABASE_URL")
    if not binary or not database:
        pytest.skip("Set the actual release binary and disposable database URL")
    port = int(os.environ.get("AIGOV_LANGGRAPH_TEST_PORT", "18618"))
    return {row["case"]: row for row in run(Path(binary), database, port)}


@pytest.mark.parametrize("case", CASES)
def test_native_langgraph_and_core(case, observed):
    row = observed[case]
    assert row["verification_checks"] >= 4
    approved = case in {"approved", "approved_noop", "changed_arguments", "replay"}
    assert row["executed"] is approved
    assert row["receipt_recorded"] is approved
    assert row["receipt_count"] == int(approved)
    assert row["effect_count"] == int(approved and case != "approved_noop")
