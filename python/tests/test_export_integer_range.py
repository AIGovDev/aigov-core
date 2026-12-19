"""Integer-range boundary tests for signed export documents (Python side of the shared vectors).

Accepted documents must produce the digest in the shared fixture, which the Rust test also checks.
Refused documents must raise ValueError. Out-of-range integers are never converted to floats.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from aigov_py.audit_export_signing import (
    EXPORT_INTEGER_MAX,
    EXPORT_INTEGER_MIN,
    document_digest_sha256,
)

ROOT = Path(__file__).resolve().parents[2]
VECTORS = ROOT / "contracts/fixtures/interop/export-integer-range-vectors.json"


def test_shared_range_matches_rust_i64_and_u64() -> None:
    assert EXPORT_INTEGER_MIN == -(2**63)
    assert EXPORT_INTEGER_MAX == 2**64 - 1


def test_integer_range_vectors_agree_with_rust() -> None:
    fixture = json.loads(VECTORS.read_text(encoding="utf-8"))
    assert fixture["range"] == {"min": EXPORT_INTEGER_MIN, "max": EXPORT_INTEGER_MAX}
    for case in fixture["cases"]:
        name, text, expect = case["name"], case["document_text"], case["expect"]
        if expect == "accept":
            digest = document_digest_sha256(json.loads(text))
            assert digest == case["document_sha256"], (
                f"{name}: digest differs from Rust"
            )
        elif expect == "refuse":
            with pytest.raises(ValueError):
                document_digest_sha256(json.loads(text))
        else:
            raise AssertionError(f"{name}: unknown expectation {expect}")


def test_boundaries_are_inclusive() -> None:
    document_digest_sha256({"v": EXPORT_INTEGER_MAX})
    document_digest_sha256({"v": EXPORT_INTEGER_MIN})


@pytest.mark.parametrize(
    "value", [EXPORT_INTEGER_MAX + 1, EXPORT_INTEGER_MIN - 1, 10**30]
)
def test_out_of_range_integers_are_refused_not_converted(value: int) -> None:
    with pytest.raises(ValueError, match="integers outside"):
        document_digest_sha256({"v": value})


def test_out_of_range_integer_nested_in_a_list_is_refused() -> None:
    with pytest.raises(ValueError, match="integers outside"):
        document_digest_sha256({"a": [{"b": EXPORT_INTEGER_MAX + 1}]})


def test_floats_are_still_refused() -> None:
    with pytest.raises(ValueError, match="floating-point"):
        document_digest_sha256({"v": 1.0})


def test_booleans_are_not_treated_as_integers() -> None:
    # bool is a subclass of int in Python; it must not be range-checked as an integer.
    document_digest_sha256({"flag": True, "other": False})
