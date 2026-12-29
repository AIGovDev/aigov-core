"""Approval revocation (aigov.approval_revocation.v1): shared vectors, and the consumer rule that a revoked approval authorizes nothing.

Authorization revocation semantics are not changed by this artifact; the test below checks both directions.
"""
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from aigov_py import authorization_hybrid as ah
from aigov_py.crypto_trust import load_trust

ROOT = Path(__file__).resolve().parents[2]
VECTORS = json.loads((ROOT / "contracts" / "approval-revocation" / "vectors.json").read_text(encoding="utf-8"))
PHASE4 = json.loads((ROOT / "contracts" / "phase4" / "vectors.json").read_text(encoding="utf-8"))


def _utc(text: str) -> datetime:
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)


def _observe(case):
    now = _utc(case["now_utc"])
    try:
        ids = ah.approval_revoked_ids(case["artifact"]["envelope"], case["artifact"]["payload"], load_trust(case["trust"]),
                                      ah.Times(now=now, key_time=now), case["tenant"])
        return {"result": "revoked", "approval_ids": sorted(ids)}
    except ah.AuthRefused:
        return {"result": "refused"}


@pytest.mark.parametrize("case", VECTORS["cases"], ids=[c["name"] for c in VECTORS["cases"]])
def test_approval_revocation_vector(case):
    assert _observe(case) == case["expected"]


def _accepted_input():
    case = next(c for c in PHASE4["cases"] if c["name"] == "auth_accepted")
    return case["input"]


def _verify(known):
    i = _accepted_input()
    times = ah.Times(now=_utc(i["now"]), key_time=_utc(i["key_time"]))
    return ah.verify_authorization(
        i["authorization"]["envelope"], i["authorization"]["payload"],
        i["approval"]["envelope"], i["approval"]["payload"],
        load_trust(i["trust"]), times, ah.Action(**i["action"]), known)


def test_the_accepted_authorization_still_verifies_with_no_approval_revoked():
    _verify(ah.KnownState(revoked=set(), consumed=set(), revoked_approvals=set()))


def test_a_revoked_approval_authorizes_nothing():
    approval_id = _accepted_input()["approval"]["payload"]["approval_id"]
    with pytest.raises(ah.AuthRefused, match="approval_revoked"):
        _verify(ah.KnownState(revoked=set(), consumed=set(), revoked_approvals={approval_id}))


def test_revoking_a_different_approval_does_not_affect_this_authorization():
    _verify(ah.KnownState(revoked=set(), consumed=set(), revoked_approvals={"some-other-approval"}))


def test_authorization_revocation_is_unchanged_by_approval_revocation():
    auth_id = _accepted_input()["authorization"]["payload"]["authorization_id"]
    with pytest.raises(ah.AuthRefused, match="authorization_revoked"):
        _verify(ah.KnownState(revoked={auth_id}, consumed=set(), revoked_approvals=set()))
