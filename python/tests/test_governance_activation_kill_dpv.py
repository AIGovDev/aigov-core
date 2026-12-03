"""Process termination during signed policy activation, with concurrent issuance and recovery.

The activating host is a Core started on policy revision 2. Its start anchors revision 2 in PostgreSQL. The test SIGKILLs that host
after activation was acknowledged (the anchor commit precedes the host's readiness), keeps issuance running on the revision-1 hosts,
then recovers by starting a fresh host on revision 2.

Not covered here: a kill strictly before the anchor commit. policy_anchor.rs has no fault-injection point, so that window cannot be
targeted from the harness without adding a hook to the product code.
"""

from __future__ import annotations

import uuid

import pytest

from test_governance_http import (  # noqa: F401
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
from test_crash_consistency_core import free_port  # noqa: F401

pytestmark = pytest.mark.skipif(not ADMIN_URL, reason="needs AIGOV_TEST_PG_ADMIN_URL")


def _calls(g, host, count: int, tag: str) -> list[tuple[str, str]]:
    out = []
    for i in range(count):
        approval = f"human_approved-{uuid.uuid4().hex}"
        call = f"call-{tag}-{i}-{uuid.uuid4().hex[:6]}"
        _approve(host, approval, call)
        out.append((call, approval))
    return out


def test_termination_after_activation_keeps_the_superseded_revision_out_and_recovers(tmp_path, database):  # noqa: F811
    g = Governance(tmp_path, database)
    bundle_v2 = g.issuer.bundle(tmp_path / "policy-v2.json", "2")
    try:
        hosts = [g.host(n) for n in ("a", "b")]
        calls1 = _calls(g, hosts[0], 120, "w1")
        activation = {}

        def activate_then_kill():
            _wait_for_issuance(database, 5)
            v2 = g.host("activator", bundle=bundle_v2, kids=["exe-1"])
            # Activation is acknowledged once the host serves: its anchor commit is already in the database.
            anchor = _policy_anchor(database)
            activation["revision"] = anchor[0]
            activation["acknowledged"] = _db_now(database)
            v2.proc.kill()  # SIGKILL: no shutdown path runs
            v2.proc.wait(timeout=10)
            return activation["acknowledged"]

        results1, _ = _run_flood(hosts, calls1, during=activate_then_kill)
        assert activation.get("revision") == 2, f"activation did not anchor revision 2: {activation}"

        auths = _issued(database)
        rev1 = [a for a in auths if a["payload"]["policy_revision"] == "1"]
        assert all(a["issued_at"] <= activation["acknowledged"] for a in rev1), "revision 1 issued after the activation was acknowledged"
        superseded = [r for r in results1 if r[1] == 409]
        assert superseded, "the revision-1 hosts must refuse once revision 2 is anchored"
        assert all("POLICY_REVISION_SUPERSEDED" in str(r[2]) for r in superseded), superseded[:2]

        # Recovery: the anchor still holds revision 2 and a fresh host on revision 2 serves. Revision 1 stays refused.
        assert _policy_anchor(database)[0] == 2
        recovered = g.host("recovered", bundle=bundle_v2, kids=["exe-1"])
        calls2 = _calls(g, recovered, 40, "w2")
        results2, _ = _run_flood([recovered, hosts[0], hosts[1]], calls2)
        ok2 = [r for r in results2 if r[1] == 200 and _authorization(r[2])]
        assert ok2 and all(r[0] == 0 for r in ok2), [r[0] for r in ok2]
        assert all(r[1] == 409 for r in results2 if r[0] in (1, 2)), [(r[0], r[1]) for r in results2 if r[0] in (1, 2)][:5]

        auths = _issued(database)
        assert {a["payload"]["policy_revision"] for a in auths} == {"1", "2"}
        consumed = _consumed(database)
        assert len(consumed) == len(set(consumed)) == len(auths), (len(consumed), len(auths))
        for a in auths:
            _verify_authorization({"payload": a["payload"], "signature": a["signature"]},
                                  g.registry.world.keys[a["payload"]["signing_key_id"]][1])
        _chain_from_database(database, TENANT)
    finally:
        g.close()
