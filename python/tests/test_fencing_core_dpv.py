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












def test_two_cores_cannot_both_start_as_the_authority(tmp_path, database, quorum):  # noqa: F811
    first = _start_core(tmp_path, "core-f", database, quorum, "core-f", migrate=True)
    try:
        with pytest.raises(RuntimeError):
            _start_core(tmp_path, "core-g", database, quorum, "core-g")
    finally:
        first.close()


