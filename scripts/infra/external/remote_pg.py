"""Remote PostgreSQL operations for the external fault tests: infrastructure fencing, promotion and rejoin.

The reference procedures in python/aigov_py/failover.py run locally against local data directories. These
adapters run the same steps on the node that owns the data directory, through RemoteExecutor (bounded, identity-checked,
allowlisted). The SQL helpers of failover.py (received_lsn, promoted_timeline, ...) take a URL and run unchanged from the
orchestrator.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Callable

from guard import GuardError
from remote import RemoteExecutor
from transport import PG_BIN_PREFIX, DATA_PREFIX  # noqa: F401  (documented prefixes)

PG_UNIT = "aigov-test-postgres.service"


class FencingUnconfirmed(RuntimeError):
    """Mirror of python/aigov_py/infra_fencing.FencingUnconfirmed: the caller must not promote."""


@dataclass(frozen=True)
class NodeSpec:
    name: str          # logical node, for example node-a
    host: str          # executor host name, for example core-a
    data_dir: str      # under DATA_PREFIX
    url: str           # libpq URL reachable from the orchestrator (TLS required)


def reachable(url: str, timeout: float = 3.0) -> bool:
    import psycopg
    try:
        with psycopg.connect(url, connect_timeout=int(timeout)) as c:
            c.execute("select 1")
        return True
    except Exception:
        return False


class RemoteFencer:
    """Infrastructure fencing by stopping the node's PostgreSQL unit. Confirmed only when the node no longer answers."""

    def __init__(self, ex: RemoteExecutor, nodes: dict[str, NodeSpec], probe: Callable[[str], bool] = reachable):
        self.ex = ex
        self.nodes = nodes
        self.probe = probe

    def confirm(self, node: str):
        spec = self.nodes[node]
        if self.probe(spec.url):
            raise FencingUnconfirmed(f"{node}: still accepting connections")
        return {"node": node, "method": "systemd-stop", "port_refused": True, "confirmed_at": time.time()}

    def fence(self, node: str, deadline: float = 30.0):
        spec = self.nodes[node]
        self.ex.run(spec.host, ["sudo", "systemctl", "stop", PG_UNIT])
        end = time.time() + deadline
        while time.time() < end:
            if not self.probe(spec.url):
                return self.confirm(node)
            time.sleep(1.0)
        raise FencingUnconfirmed(f"fencing of {node} was not confirmed within {deadline} s")

    def start(self, node: str) -> None:
        self.ex.run(self.nodes[node].host, ["sudo", "systemctl", "start", PG_UNIT])


def remote_promote(ex: RemoteExecutor, node: NodeSpec, pg_bin: str = PG_BIN_PREFIX) -> None:
    """Promote the candidate on its own host. Refuses a data directory outside the disposable prefix (transport check)."""
    ex.run(node.host, ["sudo", "-u", "postgres", pg_bin + "pg_ctl", "promote", "-D", node.data_dir, "-w"], timeout=180)


def remote_rejoin(ex: RemoteExecutor, former: NodeSpec, source_conninfo: str, fencer: RemoteFencer,
                  pg_bin: str = PG_BIN_PREFIX) -> None:
    """Return the former primary as a standby. It must be stopped first (fenced); pg_rewind runs before it serves again."""
    if reachable(former.url):
        raise GuardError("former primary is still accepting connections; it must be fenced before rejoin")
    ex.run(former.host, ["sudo", "-u", "postgres", pg_bin + "pg_rewind", "--target-pgdata", former.data_dir,
                         "--source-server", source_conninfo], timeout=600)
    ex.run(former.host, ["sudo", "-u", "postgres", "touch", former.data_dir + "/standby.signal"])
    fencer.start(former.name)
