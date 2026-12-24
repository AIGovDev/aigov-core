"""Shared Phase 4 authorization vectors, checked by the Python reference (contracts/phase4/vectors.json and rust_vectors.json).

The Rust suite (rust/tests/phase4_vectors.rs) reads the same files and must reach the same verdict for every case.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from aigov_py.crypto_trust import load_trust

from aigov_py import authorization_hybrid as ah

ROOT = Path(__file__).resolve().parents[2]
PY = json.loads(
    (ROOT / "contracts" / "phase4" / "vectors.json").read_text(encoding="utf-8")
)
RS = json.loads(
    (ROOT / "contracts" / "phase4" / "rust_vectors.json").read_text(encoding="utf-8")
)
CASES = [(g, c) for g, doc in (("python", PY), ("rust", RS)) for c in doc["cases"]]


def _utc(text: str) -> datetime:
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)


def _run(case: dict):
    i = case["input"]
    times = ah.Times(now=_utc(i["now"]), key_time=_utc(i["key_time"]))
    trust = load_trust(i["trust"])
    kind = case["kind"]
    if kind == "authorization":
        ah.verify_authorization(
            i["authorization"]["envelope"],
            i["authorization"]["payload"],
            i["approval"]["envelope"],
            i["approval"]["payload"],
            trust,
            times,
            ah.Action(**i["action"]),
            ah.KnownState(revoked=set(i["revoked"]), consumed=set(i["consumed"])),
        )
        return "ok"
    if kind == "approval":
        ah.verify_approval(
            i["envelope"], i["payload"], trust, times, ah.Action(**i["action"])
        )
        return "ok"
    if kind == "revocation":
        return {
            "revoked": sorted(
                ah.revoked_ids(i["envelope"], i["payload"], trust, times, i["tenant"])
            )
        }
    raise AssertionError(f"unknown kind {kind}")


@pytest.mark.parametrize(
    "generator,case", CASES, ids=lambda x: x if isinstance(x, str) else x["name"]
)
def test_reference_agrees_with_the_shared_vector(generator: str, case: dict) -> None:
    expect = case["expect"]
    try:
        got = _run(case)
    except ah.AuthRefused as exc:
        assert isinstance(expect, dict) and expect.get("refuse_contains") in str(exc), (
            f"{exc}"
        )
        return
    if expect == "ok":
        assert got == "ok", got
    else:
        assert got == expect, got


def test_vectors_cover_acceptance_and_every_refusal_family() -> None:
    names = {c["name"] for _, c in CASES}
    assert any("accepted" in n for n in names)
    for family in (
        "expired",
        "replayed",
        "revoked",
        "tool_substituted",
        "audience",
        "signature_stripped",
        "tenant",
        "purpose_confusion",
    ):
        assert any(family in n for n in names), family
