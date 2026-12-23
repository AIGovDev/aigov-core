"""Cross-repository contract: policy-signature verification vectors.

``contracts/policy-signing/vectors.json`` is the shared contract. Each vector records the
outcome of the canonical verifier (``aigov_py.policy_bundle_signing``). Compliance Engine
carries a copy of the same file and must produce the same outcomes. If this test fails, the
canonical verifier changed: update the contract only with a reviewed, deliberate change,
and tell the Compliance Engine side.
"""

import json
from pathlib import Path

import pytest

from aigov_py.policy_bundle_signing import (
    load_trust_from_env_json,
    verify_policy_bundle_ed25519,
)

VECTORS_PATH = Path(__file__).resolve().parents[2] / "contracts" / "policy-signing" / "vectors.json"
VECTORS = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))["vectors"]


@pytest.mark.parametrize("vector", VECTORS, ids=[v["name"] for v in VECTORS])
def test_canonical_outcome_matches_contract(vector):
    trust = load_trust_from_env_json(json.dumps(vector["trust"]))
    try:
        verify_policy_bundle_ed25519(vector["policy"], trust=trust)
        outcome = "accept"
    except ValueError:
        outcome = "refuse"
    assert outcome == vector["core_outcome"]
