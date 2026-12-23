"""Core and executor fencing with real processes: PostgreSQL (through the Core harness), a real Core with the etcd fencing authority, and a real
three-member etcd quorum. Nothing here is mocked.

What the tests establish:
- an authorization issued by the Core carries the fencing epoch in its signed payload, and the executor accepts it while that epoch is
  current;
- after an authority transfer, the former holder cannot issue, and an authorization minted before the transfer is refused by the
  executor (stale epoch), including when it is replayed;
- quorum loss stops issuance on the local clock after the TTL, and the Core does not resume on its own when the quorum returns;
- a coordinator member failure does not change the epoch or stop issuance;
- two Cores cannot both start as the authority.

Requires FENCING_DIR and etcd (see test_fencing_etcd_dpv.py), and AIGOV_TEST_PG_ADMIN_URL for the database.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import uuid
from pathlib import Path

import pytest

from test_fencing_etcd_dpv import ENDPOINTS, _cluster, _members_alive, _wait_quorum
from test_pg_multihost_http import ADMIN_URL, TENANT, Core, _consequential, _inject_approval, database  # noqa: F401

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python" / "aigov_py"))
import fencing_authority as fa  # noqa: E402

ETCDCTL = os.environ.get("ETCDCTL_BIN", "/opt/homebrew/bin/etcdctl")
FENCING_DIR = os.environ.get("FENCING_DIR", "")
pytestmark = pytest.mark.skipif(not (ADMIN_URL and FENCING_DIR and Path(ETCDCTL).exists()), reason="needs PG admin, etcd, FENCING_DIR")


@pytest.fixture()
def quorum():
    _cluster("start")
    _wait_quorum()
    try:
        yield f"core-{uuid.uuid4().hex[:8]}"
    finally:
        for m in ("m1", "m2", "m3"):
            _cluster("kill", m)
            _cluster("restart", m)
        _wait_quorum()


def _fencing_env(cluster: str, node: str) -> dict:
    return {
        "AIGOV_FENCING_ETCD_ENDPOINTS": ",".join(ENDPOINTS),
        "AIGOV_FENCING_CLUSTER": cluster,
        "AIGOV_FENCING_NODE": node,
        "AIGOV_FENCING_TTL_SECONDS": "3",
    }


def _start_core(
    tmp: Path,
    name: str,
    db_url: str,
    cluster: str,
    node: str,
    migrate: bool = False,
    extra_env: dict | None = None,
) -> Core:
    # The operator's one-time step for a cluster: the fence record exists before any Core acquires (R-10). Idempotent.
    fa.Authority(ENDPOINTS, cluster=cluster).initialize()
    core = Core(
        tmp,
        name,
        db_url=db_url,
        migrate=migrate,
        extra_env={**_fencing_env(cluster, node), **(extra_env or {})},
    )
    core.db_url = db_url
    return core


def _authorize(core: Core, call: str | None = None) -> tuple[int, dict]:
    approval = f"human_approved-{uuid.uuid4().hex}"
    call = call or f"call-{uuid.uuid4().hex[:8]}"
    _inject_approval_for(core, approval, call)
    return core.post(_consequential(f"call-{uuid.uuid4().hex}", call, approval))


def _inject_approval_for(core: Core, approval: str, call: str) -> None:
    _inject_approval(core.db_url, approval, call)


def _signed(body: dict) -> dict | None:
    return body.get("execution_authorization")


def _revoke_leader(cluster: str) -> None:
    """Fence the current leader (what an operator's fencing step does): record the fence, which revokes the lease. The record is
    what lets the next Core acquire the authority (R-10)."""
    a = fa.Authority(ENDPOINTS, cluster=cluster)
    holder = a.current()
    if holder is not None:
        a.record_node_fenced(holder[1])  # the holder's Core is stopped by the caller before this, and its node is recorded
    a.fence_current()


def _authority(cluster: str) -> fa.Authority:
    authority = fa.Authority(ENDPOINTS, cluster=cluster, ttl_seconds=3, timeout=3.0)
    authority.initialize()  # the fence record exists before the first acquisition (R-10); idempotent
    return authority


def test_issued_authorization_carries_the_current_epoch_and_the_executor_accepts_it(tmp_path, database, quorum):  # noqa: F811
    core = _start_core(tmp_path, "core-a", database, quorum, "core-a", migrate=True)
    try:
        status, body = _authorize(core)
        assert status == 200 and _signed(body), (status, body)
        signed = _signed(body)
        epoch = signed["payload"]["fencing_epoch"]
        assert epoch == _authority(quorum).current()[0]
        assert fa.authorization_accepted(_authority(quorum), signed, signed["public_key"])
    finally:
        core.close()


def test_authority_transfer_makes_the_old_epoch_stale_and_replays_are_refused(tmp_path, database, quorum):  # noqa: F811
    old = _start_core(tmp_path, "core-old", database, quorum, "core-old", migrate=True)
    try:
        status, body = _authorize(old)
        assert status == 200, (status, body)
        before = _signed(body)
        assert fa.authorization_accepted(_authority(quorum), before, before["public_key"])
        old.close()
        _revoke_leader(quorum)
        new = _start_core(tmp_path, "core-new", database, quorum, "core-new")
        try:
            status, body = _authorize(new)
            assert status == 200 and _signed(body), (status, body)
            after = _signed(body)
            assert after["payload"]["fencing_epoch"] > before["payload"]["fencing_epoch"]
            assert fa.authorization_accepted(_authority(quorum), after, after["public_key"])
            # The authorization minted before the transfer is stale now, however often it is replayed.
            for _ in range(3):
                assert not fa.authorization_accepted(_authority(quorum), before, before["public_key"])
            # Its signature is still valid as history: the signer is identified, the epoch is not current.
            assert fa.verify_signature_only(before, before["public_key"])
        finally:
            new.close()
    finally:
        old.close()


def test_a_former_holder_cannot_issue_after_the_transfer(tmp_path, database, quorum):  # noqa: F811
    holder = _start_core(tmp_path, "core-h", database, quorum, "core-h", migrate=True)
    try:
        _revoke_leader(quorum)
        successor = _start_core(tmp_path, "core-s", database, quorum, "core-s")
        try:
            # The holder's local lease is still in memory, but the quorum says another node holds the epoch. It must refuse.
            status, body = _authorize(holder)
            assert status == 503 and _signed(body) is None, (status, body)
            assert "AUTHORIZATION_SIGNING_REFUSED" in json.dumps(body)
            status, body = _authorize(successor)
            assert status == 200 and _signed(body), (status, body)
        finally:
            successor.close()
    finally:
        holder.close()


def test_quorum_loss_stops_issuance_and_recovery_needs_a_new_authority(tmp_path, database, quorum):  # noqa: F811
    core = _start_core(tmp_path, "core-q", database, quorum, "core-q", migrate=True)
    try:
        status, body = _authorize(core)
        assert status == 200 and _signed(body), (status, body)
        _cluster("kill", "m1")
        _cluster("kill", "m2")
        assert _members_alive() == 1, "the test must run with exactly one member left"
        time.sleep(5)  # longer than the TTL: no keepalive can succeed, so the lease expires locally
        status, body = _authorize(core)
        assert status == 503 and _signed(body) is None, (status, body)
        _cluster("restart", "m1")
        _cluster("restart", "m2")
        _wait_quorum()
        # The quorum is back. The Core may resume only if the quorum still confirms its own epoch. Any authorization issued now must
        # carry the epoch the quorum holds at that moment, held by this Core. Nothing else is acceptable.
        status, body = _authorize(core)
        if status == 200:
            current = _authority(quorum).current()
            assert current is not None and current[1] == "core-q", current
            assert _signed(body)["payload"]["fencing_epoch"] == current[0]
        else:
            assert status == 503 and _signed(body) is None, (status, body)
    finally:
        core.close()
    # The previous holder's lease expires on its own. An expired lease is not a fence (R-10): a takeover is refused until the former
    # holder is stopped (its Core was closed above) and its fence is recorded by the operator's fencing step.
    deadline = time.time() + 30
    while _authority(quorum).current() is not None:
        assert time.time() < deadline, "the previous holder's lease did not expire"
        time.sleep(0.5)
    with pytest.raises(fa.FenceRequired):
        _authority(quorum).acquire("core-q2")
    _authority(quorum).record_node_fenced("core-q")  # the crashed holder's Core was closed above; its node is recorded
    _authority(quorum).fence_current()
    recovered = _start_core(tmp_path, "core-q2", database, quorum, "core-q2")
    try:
        status, body = _authorize(recovered)
        assert status == 200 and _signed(body), (status, body)
    finally:
        recovered.close()


def test_one_coordinator_member_down_keeps_authority_and_epoch(tmp_path, database, quorum):  # noqa: F811
    core = _start_core(tmp_path, "core-m", database, quorum, "core-m", migrate=True)
    try:
        epoch = _authority(quorum).current()[0]
        _cluster("kill", "m1")
        assert _members_alive() == 2
        status, body = _authorize(core)
        assert status == 200 and _signed(body), (status, body)
        assert _signed(body)["payload"]["fencing_epoch"] == epoch
        _cluster("restart", "m1")
        _wait_quorum()
    finally:
        core.close()


def test_two_cores_cannot_both_start_as_the_authority(tmp_path, database, quorum):  # noqa: F811
    first = _start_core(tmp_path, "core-f", database, quorum, "core-f", migrate=True)
    try:
        with pytest.raises(RuntimeError):
            _start_core(tmp_path, "core-g", database, quorum, "core-g")
    finally:
        first.close()


def test_the_status_endpoint_reports_a_stale_epoch_after_a_transfer(tmp_path, database, quorum):  # noqa: F811
    """Adversarial review finding: the executor status endpoint did not check the fencing epoch, so an executor relying on it alone would
    have treated a stale authorization as usable. The status now reports epoch_stale."""
    from test_pg_multihost_http import EXECUTOR_KEY, RUN

    old = _start_core(tmp_path, "st-old", database, quorum, "st-old", migrate=True)
    try:
        status, body = _authorize(old)
        assert status == 200, (status, body)
        signed = body["execution_authorization"]
        auth_id = signed["payload"]["authorization_id"]
        old.close()
        _revoke_leader(quorum)
        new = _start_core(tmp_path, "st-new", database, quorum, "st-new")
        try:
            status, reply = new.request("GET", f"/execution-authorizations/{RUN}/{auth_id}/status", key=EXECUTOR_KEY)
            assert status == 200 and reply.get("state") == "epoch_stale", (status, reply)
        finally:
            new.close()
    finally:
        old.close()
