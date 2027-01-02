"""Replays the shared argument-binding vectors against the Python reference. Rust replays the same file (approval_api tests).

The binding excludes exactly the five keys in the shared file, and nothing else.
"""
import hashlib
import json
from pathlib import Path

import pytest

from aigov_py.canonical_json import canonical_bytes
from aigov_py.crypto_trust import payload_digest

ROOT = Path(__file__).resolve().parents[2]
VECTORS = json.loads((ROOT / "contracts" / "argument-binding" / "vectors.json").read_text(encoding="utf-8"))
EXCLUDED = set(VECTORS["excluded_keys"])


def _binding(payload):
    return payload_digest({k: v for k, v in payload.items() if k not in EXCLUDED})


def test_excluded_keys_are_exactly_the_five_reserved_fields():
    assert VECTORS["excluded_keys"] == ["authorization", "approval", "authenticated_principal", "authenticated_identity", "authenticated_role"]


@pytest.mark.parametrize("case", VECTORS["cases"], ids=[c["name"] for c in VECTORS["cases"]])
def test_argument_binding_vector(case):
    expect = case["expect"]
    if expect["result"] == "refused":
        with pytest.raises(ValueError):
            _binding(case["payload"])
        return
    body = {k: v for k, v in case["payload"].items() if k not in EXCLUDED}
    assert canonical_bytes(body).decode("utf-8") == expect["canonical"]
    assert hashlib.sha256(expect["canonical"].encode("utf-8")).hexdigest() == expect["sha256"]
    assert _binding(case["payload"]) == expect["sha256"]
