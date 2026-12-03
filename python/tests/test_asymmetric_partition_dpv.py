"""Asymmetric network partitions between a Core and the etcd authority, with real processes.

Each etcd member is reached through a TCP proxy that can drop traffic in one direction only. A request can reach etcd while its reply never
returns (the Core sends and hears nothing), or the reverse. The Core must fail closed when it cannot confirm authority, and must keep the
quorum's epoch when only a minority of links is cut.
"""

from __future__ import annotations

import json
import socket
import threading
import time
import uuid
from pathlib import Path

import pytest

from test_fencing_etcd_dpv import ENDPOINTS, _cluster, _wait_quorum
from test_fencing_core_dpv import _authority, _authorize, quorum  # noqa: F401
from test_pg_multihost_http import Core, database  # noqa: F401


class DirectionalProxy:
    """Forwards one etcd member's traffic. ``drop_up`` discards client-to-member bytes; ``drop_down`` discards member-to-client bytes."""

    def __init__(self, listen_port: int, target_port: int) -> None:
        self.listen_port = listen_port
        self.target_port = target_port
        self.drop_up = False
        self.drop_down = False
        self._server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server.bind(("127.0.0.1", listen_port))
        self._server.listen(32)
        self._stop = False
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while not self._stop:
            try:
                client, _ = self._server.accept()
            except OSError:
                return
            try:
                upstream = socket.create_connection(("127.0.0.1", self.target_port), timeout=5)
            except OSError:
                client.close()
                continue
            threading.Thread(target=self._pump, args=(client, upstream, "up"), daemon=True).start()
            threading.Thread(target=self._pump, args=(upstream, client, "down"), daemon=True).start()

    def _pump(self, src: socket.socket, dst: socket.socket, direction: str) -> None:
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                dropped = self.drop_up if direction == "up" else self.drop_down
                if not dropped:
                    dst.sendall(data)
        except OSError:
            pass
        finally:
            for s in (src, dst):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                s.close()

    def close(self) -> None:
        self._stop = True
        self._server.close()


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.fixture()
def proxies(quorum):  # noqa: F811
    _cluster("start")
    _wait_quorum()
    ps = [DirectionalProxy(_free_port(), int(url.rsplit(":", 1)[1])) for url in ENDPOINTS]
    try:
        yield ps
    finally:
        for p in ps:
            p.close()


def _proxy_endpoints(ps) -> list[str]:
    return [f"http://127.0.0.1:{p.listen_port}" for p in ps]


def _core_through(tmp_path, database, quorum_name, ps, name):  # noqa: F811
    # The operator's one-time step (R-10), performed on the real members, not through the partition proxies. Idempotent.
    import fencing_authority as fa

    fa.Authority(ENDPOINTS, cluster=quorum_name).initialize()
    env = {
        "AIGOV_FENCING_ETCD_ENDPOINTS": ",".join(_proxy_endpoints(ps)),
        "AIGOV_FENCING_CLUSTER": quorum_name,
        "AIGOV_FENCING_NODE": name,
        "AIGOV_FENCING_TTL_SECONDS": "6",
    }
    core = Core(tmp_path, name, db_url=database, migrate=True, extra_env=env)
    core.db_url = database
    return core


def test_a_reply_blackhole_makes_the_core_fail_closed_and_recovery_is_confirmed(tmp_path, database, proxies, quorum):  # noqa: F811
    node = f"asym-{uuid.uuid4().hex[:6]}"
    core = _core_through(tmp_path, database, quorum, proxies, node)
    try:
        status, body = _authorize(core)
        assert status == 200 and body.get("execution_authorization"), (status, body)
        epoch_before = body["execution_authorization"]["payload"]["fencing_epoch"]
        # Requests still reach etcd on every link, but no reply comes back. The Core cannot confirm its authority.
        for p in proxies:
            p.drop_down = True
        status, body = _authorize(core)
        assert status == 503 and "execution_authorization" not in json.dumps(body), (status, body)
        # Heal the links. The Core may resume only if the quorum still confirms its own epoch, so any authorization issued now carries it.
        for p in proxies:
            p.drop_down = False
        time.sleep(7)  # longer than the TTL: the lease that could not be renewed has expired, and the Core must not carry on without it
        status, body = _authorize(core)
        if status == 200:
            current = _authority(quorum).current()
            assert current is not None and current[1] == node, current
            assert body["execution_authorization"]["payload"]["fencing_epoch"] == current[0]
            assert current[0] == epoch_before
        else:
            assert status == 503, (status, body)
    finally:
        core.close()


def test_a_minority_of_cut_links_does_not_stop_a_core_that_still_reaches_the_quorum(tmp_path, database, proxies, quorum):  # noqa: F811
    core = _core_through(tmp_path, database, quorum, proxies, f"asym2-{uuid.uuid4().hex[:6]}")
    try:
        status, body = _authorize(core)
        assert status == 200, (status, body)
        epoch = body["execution_authorization"]["payload"]["fencing_epoch"]
        # Two of three links lose their replies. The third still answers: the quorum is reachable through it.
        proxies[0].drop_down = True
        proxies[1].drop_down = True
        status, body = _authorize(core)
        assert status == 200, (status, body)
        assert body["execution_authorization"]["payload"]["fencing_epoch"] == epoch
    finally:
        for p in proxies:
            p.drop_down = False
        core.close()


def test_an_upstream_blackhole_on_every_link_refuses_and_the_executor_cannot_verify(tmp_path, database, proxies, quorum):  # noqa: F811
    lease_authority = _authority(quorum)  # direct path, used only to confirm the lease still exists
    core = _core_through(tmp_path, database, quorum, proxies, f"asym3-{uuid.uuid4().hex[:6]}")
    try:
        status, body = _authorize(core)
        assert status == 200, (status, body)
        signed = body["execution_authorization"]
        for p in proxies:
            p.drop_up = True
        status, body = _authorize(core)
        assert status == 503, (status, body)
        # The executor reads authority through the same broken links: it must refuse rather than accept.
        import sys

        sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "python" / "aigov_py"))
        import fencing_authority as fa

        broken = fa.Authority(_proxy_endpoints(proxies), cluster=quorum, ttl_seconds=3, timeout=2.0)
        with pytest.raises(fa.AuthorityUnavailable):
            fa.authorization_accepted(broken, signed, signed["public_key"])
        # Every keepalive failed for longer than the TTL, so etcd has expired the lease: the authority is gone, which is the fail-closed
        # outcome. The executor was refused above; the lease itself is not expected to survive the blackhole.
        assert lease_authority.current() is None
    finally:
        for p in proxies:
            p.drop_up = False
        core.close()
