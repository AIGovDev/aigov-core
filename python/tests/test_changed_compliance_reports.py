"""Tests for distinguishing namespace-only report edits from new audit reports."""

from __future__ import annotations

import importlib.util
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "changed_compliance_reports.py"
SPEC = importlib.util.spec_from_file_location("changed_compliance_reports", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def test_normalize_namespace_ignores_only_product_and_owner_names():
    retired = "Gov" + "AI"
    old = (
        f"{retired} Core (`{retired.lower()}-core`) used "
        f"{retired.upper()}_CONFIG and "
        f"https://github.com/MonikaDvorackova/{retired.lower()}-core.  \n"
    )
    new = (
        "AIGov Core (`aigov-core`) used AIGOV_CONFIG and "
        "https://github.com/AIGovDev/aigov-core.\n"
    )
    assert MODULE.normalize_namespace(old) == MODULE.normalize_namespace(new)


def test_normalize_namespace_preserves_non_namespace_changes():
    old = "A gate rejects invalid evidence.\n"
    new = "A gate accepts invalid evidence.\n"
    assert MODULE.normalize_namespace(old) != MODULE.normalize_namespace(new)
