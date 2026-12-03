"""Process termination at each policy activation boundary, under concurrent revision-1 issuance.

The activating host is a fault-injection Core (feature `fault-injection`, test binary only) started on revision 2. It exits at one of
four persistence boundaries in policy_anchor.rs. Afterwards the test checks:

- the anchor is exactly what the boundary implies (rolled back before the commit, committed after it);
- a restart on the old bundle refuses when the filesystem watermark is ahead of the anchor, and starts when it is not;
- a restart on the new bundle recovers and serves revision 2;
- no revision-1 authorization is issued after an acknowledged commit; approvals are consumed once; every authorization verifies;
  the chain verifies.

The fault binary is target-fault/release/aigov_audit (make fault-injection build). Release binaries contain no crash points.
"""

from __future__ import annotations

import uuid

import pytest

from test_crash_consistency_core import BIN as FAULT_BIN
from test_governance_http import (  # noqa: F401
    STAGING,
    Governance,
    _approve,
    _chain_from_database,
    _consumed,
    _db_now,
    _issued,
    _policy_anchor,
    _run_flood,
    _verify_authorization,
    _wait_for_issuance,
)
from test_pg_multihost_http import ADMIN_URL, TENANT, _authorization, database  # noqa: F401
from test_pg_multihost_http import Core as PlainCore

pytestmark = pytest.mark.skipif(
    not (ADMIN_URL and FAULT_BIN.exists()), reason="needs AIGOV_TEST_PG_ADMIN_URL and the fault-injection Core binary"
)

# boundary -> (anchor revision after the crash, does a restart on the old bundle refuse?)
BOUNDARIES = {
    "policy_before_anchor_write": (1, False),
    "policy_after_anchor_write_in_transaction": (1, False),
    "policy_after_filesystem_write_before_commit": (1, True),
    "policy_after_commit_before_return": (2, True),
}


def _env(g: Governance, bundle, host: str) -> dict:
    host_dir = g.tmp / f"host-{host}"
    return {
        **STAGING,
        "AIGOV_POLICY_BUNDLE_FILE": str(bundle),
        "AIGOV_POLICY_TRUST_ED25519_JSON": g.issuer.trust_env(),
        **g.registry.publish(host_dir / "registry", ["exe-1"]),
    }


def _start_node(g: Governance, bundle, *, crash_at: str | None = None) -> PlainCore:
    """The activating host. Its ledger directory (and so its filesystem watermark) is the same for every start.

    The crashing start runs as staging, the same environment as the other starts, and names it for the fault build explicitly. dev
    skips policy anchoring, so the crash points are unreachable there."""
    env = _env(g, bundle, "node")
    if crash_at is not None:
        # The fault build refuses non-dev starts unless the test names staging; the crash points sit in the anchoring path, which
        # only non-dev starts run.
        env["AIGOV_TEST_FAULT_ALLOW_ENV"] = "staging"
    return PlainCore(g.tmp, "node", db_url=g.db_url, extra_env=env, crash_at=crash_at)


@pytest.mark.parametrize("boundary", list(BOUNDARIES))
def test_crash_at_each_activation_boundary_keeps_policy_consistent(tmp_path, database, boundary):  # noqa: F811
    expected_anchor, old_bundle_refuses = BOUNDARIES[boundary]
    g = Governance(tmp_path, database)
    bundle_v2 = g.issuer.bundle(tmp_path / "policy-v2.json", "2")
    try:
        a = g.host("a")
        b = g.host("b")
        calls = []
        for i in range(120):
            approval = f"human_approved-{uuid.uuid4().hex}"
            call = f"call-{i}-{uuid.uuid4().hex[:6]}"
            _approve(a, approval, call)
            calls.append((call, approval))

        crash_log: dict[str, str] = {}

        def activate_and_crash():
            _wait_for_issuance(database, 10)
            try:
                _start_node(g, bundle_v2, crash_at=boundary)
            except RuntimeError as exc:
                crash_log["message"] = str(exc)
            else:
                raise AssertionError(f"the activating host did not exit at {boundary}")
            return _db_now(database)

        results, crashed_at = _run_flood([a, b], calls, during=activate_and_crash)
        assert "137" in crash_log.get("message", ""), crash_log

        anchor = _policy_anchor(database)
        assert anchor is not None and anchor[0] == expected_anchor, (boundary, anchor)

        auths = _issued(database)
        if expected_anchor == 2:
            # After the acknowledged commit, revision 1 must not be issued any more.
            late = [x for x in auths if x["payload"]["policy_revision"] == "1" and x["issued_at"] > crashed_at]
            assert not late, f"revision 1 issued after the activation committed: {len(late)}"

        if old_bundle_refuses:
            # The watermark on disk is ahead of, or equal to, the committed anchor: an old-bundle restart must refuse.
            with pytest.raises(RuntimeError):
                _start_node(g, g.bundle_v1)
        else:
            # Nothing was committed and the watermark was not advanced: the old bundle still starts.
            restarted = _start_node(g, g.bundle_v1)
            restarted.close()

        # Recovery on the new bundle: the anchor advances (or already holds revision 2), and revision 2 serves.
        recovered = _start_node(g, bundle_v2)
        try:
            assert _policy_anchor(database)[0] == 2
            fresh = []
            for i in range(10):
                approval = f"human_approved-{uuid.uuid4().hex}"
                call = f"call-r-{i}-{uuid.uuid4().hex[:6]}"
                _approve(recovered, approval, call)
                fresh.append((call, approval))
            results2, _ = _run_flood([recovered], fresh)
            ok = [r for r in results2 if r[1] == 200 and _authorization(r[2])]
            assert ok, results2[:3]
            assert all(r[2]["execution_authorization"]["payload"]["policy_revision"] == "2" for r in ok)
        finally:
            recovered.close()

        auths = _issued(database)
        consumed = _consumed(database)
        assert len(consumed) == len(set(consumed)) == len(auths), (len(consumed), len(auths))
        for x in auths:
            _verify_authorization({"payload": x["payload"], "signature": x["signature"]},
                                  g.registry.world.keys[x["payload"]["signing_key_id"]][1])
        _chain_from_database(database, TENANT)
    finally:
        g.close()
