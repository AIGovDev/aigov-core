"""Runs the shared identity-assertion and canonical-JSON vectors against the Python reference (Core's Rust module reads the same files)."""
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from aigov_py import identity_assertion as ia
from aigov_py.canonical_json import canonical_bytes

ROOT = Path(__file__).resolve().parents[2] / "contracts" / "identity-assertion"
VECTORS = json.loads((ROOT / "vectors.json").read_text(encoding="utf-8"))
CANON = json.loads((ROOT / "canonical_vectors.json").read_text(encoding="utf-8"))


def _observe(case):
    try:
        trust = ia.GatewayTrust.load(case["trust"])
    except ia.TrustError:
        return {"result": "trust_refused"}
    now = datetime.strptime(case["now_utc"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    e = case["expect"]
    try:
        v = ia.verify(case["assertion"], trust, now, tenant=e["tenant"], tool=e["tool"], args_binding_hash=e["args_binding_hash"])
        return {"result": "verified", "subject": v.subject}
    except ia.IdentityRefused as err:
        return {"result": "refused", "reason": err.reason}


@pytest.mark.parametrize("case", VECTORS["cases"], ids=[c["name"] for c in VECTORS["cases"]])
def test_identity_vector(case):
    assert _observe(case) == case["expected"]


@pytest.mark.parametrize("case", CANON["cases"], ids=[str(i) for i in range(len(CANON["cases"]))])
def test_canonical_vector(case):
    assert canonical_bytes(case["input"]).decode("utf-8") == case["canonical"]


def test_domain_and_audience_are_the_shared_constants():
    assert VECTORS["domain"] == "aigov-identity-assertion-v1\n"
    assert VECTORS["audience"] == ia.AUDIENCE == "aigov-core"


def test_the_ttl_and_skew_limits_are_the_documented_values():
    assert ia.MAX_TTL_SECONDS == 300 and ia.MAX_SKEW_SECONDS == 30
