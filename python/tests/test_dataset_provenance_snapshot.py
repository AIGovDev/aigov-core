"""Automated test for the dataset provenance mechanism that the AI Act Article 10 control references.

Mapped in conformity/ai-act-control-mapping.json (control aigov.control.dataset_provenance_and_governance) to
scripts/validate_dataset_provenance_snapshot.py. The sample input is the repository example; the negative cases mutate a copy.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "validate_dataset_provenance_snapshot.py"
SAMPLE = ROOT / "examples" / "evidence-quality" / "sample-dataset-provenance-snapshot.json"

spec = importlib.util.spec_from_file_location("validate_dataset_provenance_snapshot", SCRIPT)
provenance = importlib.util.module_from_spec(spec)
spec.loader.exec_module(provenance)


def _sample() -> dict:
    return json.loads(SAMPLE.read_text(encoding="utf-8"))


def test_sample_snapshot_is_valid():
    assert SAMPLE.exists(), "the repository sample snapshot is missing"
    assert provenance.validate(_sample()) == []


def test_missing_identity_fields_are_refused():
    for key in ("dataset_id", "dataset_version"):
        snap = _sample()
        snap[key] = "  "
        assert any(key in e for e in provenance.validate(snap)), key


def test_empty_or_non_list_sources_are_refused():
    for bad in ([], "not-a-list", None):
        snap = _sample()
        snap["sources"] = bad
        assert any("sources" in e for e in provenance.validate(snap)), repr(bad)


def test_registered_must_be_a_boolean():
    snap = _sample()
    snap["sources"][0]["registered"] = "yes"
    assert any("registered must be a boolean" in e for e in provenance.validate(snap))


def test_checksum_must_be_64_lowercase_hex_when_present():
    for bad in ("ABC", "g" * 64, "A" * 64, "a" * 63):
        snap = _sample()
        snap["sources"][0]["checksum_sha256"] = bad
        assert any("checksum_sha256" in e for e in provenance.validate(snap)), bad
    snap = _sample()
    snap["sources"][0]["checksum_sha256"] = "a" * 64
    assert not any("checksum_sha256" in e for e in provenance.validate(snap))


def test_governance_approval_must_be_cited():
    snap = _sample()
    snap["governance"] = {"approval_id": "", "approval_timestamp_utc": "2026-12-13T00:00:00Z"}
    assert any("governance.approval_id" in e for e in provenance.validate(snap))
    snap = _sample()
    snap["governance"] = "none"
    assert any("governance must be an object" in e for e in provenance.validate(snap))


def test_negative_cases_do_not_mutate_the_sample():
    original = _sample()
    snap = copy.deepcopy(original)
    snap["dataset_id"] = ""
    provenance.validate(snap)
    assert _sample() == original
