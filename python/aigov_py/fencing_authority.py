"""Fencing authority backed by a quorum-replicated etcd cluster (etcd v3, JSON gateway).

Model
-----
- Leadership is one key, ``/aigov/<cluster>/leader``, created inside a lease. Acquisition is an atomic transaction that succeeds only
  when the key does not exist, so concurrent promotion has exactly one winner.
- The fencing epoch is the key's ``create_revision``. etcd revisions are strictly increasing, and a key cannot be re-created with an
  older revision, so every later leader has a strictly larger epoch. A stale holder's epoch is therefore never current again.
- Authority is checked with linearizable reads of the quorum. If the quorum cannot answer, every check raises ``AuthorityUnavailable``.
  Callers must treat that as "no authority" (fail closed). Nothing is cached.
- A leader keeps its lease alive. If the process dies or cannot reach the quorum, the lease expires, the key is deleted, and another
  candidate can acquire with a new epoch.

What this module does NOT do: it does not sign or check authorizations. The enforcement boundary is the trusted executor, which must
reject any authorization whose epoch is not the current epoch (see ``executor_accepts``). That check is only meaningful when the
authorization carries its epoch inside the signed payload, which the Core does not yet do.
"""

from __future__ import annotations

import base64
import json
import time
from dataclasses import dataclass

import requests


class AuthorityUnavailable(RuntimeError):
    """The quorum could not answer. Callers must refuse to act as leader."""


class NotLeader(RuntimeError):
    """This node does not hold the current authority."""


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def _unb64(text: str) -> str:
    return base64.b64decode(text).decode()


@dataclass(frozen=True)
class Lease:
    node: str
    epoch: int
    lease_id: str
    key: str


class Authority:
    def __init__(self, endpoints: list[str], cluster: str, ttl_seconds: int = 5, timeout: float = 3.0) -> None:
        self.endpoints = [e.rstrip("/") for e in endpoints]
        self.key = f"/aigov/{cluster}/leader"
        self.ttl = ttl_seconds
        self.timeout = timeout

    # --- transport: any endpoint may answer; a linearizable read requires the quorum, so a minority cannot answer --------------------

    def _post(self, path: str, body: dict) -> dict:
        last: Exception | None = None
        for endpoint in self.endpoints:
            try:
                r = requests.post(endpoint + path, json=body, timeout=self.timeout)
            except requests.RequestException as exc:
                last = exc
                continue
            if r.status_code == 200:
                return r.json()
            last = RuntimeError(f"{endpoint}{path}: HTTP {r.status_code} {r.text[:200]}")
        raise AuthorityUnavailable(f"no quorum answer for {path}: {last}")

    # --- authority operations --------------------------------------------------------------------------------------------------------

    def acquire(self, node: str) -> Lease:
        """Become leader if no leader exists. Raises NotLeader when another node holds authority."""
        grant = self._post("/v3/lease/grant", {"TTL": str(self.ttl)})
        lease_id = str(grant["ID"])
        value = json.dumps({"node": node})
        txn = self._post(
            "/v3/kv/txn",
            {
                "compare": [{"key": _b64(self.key), "target": "CREATE", "result": "EQUAL", "create_revision": "0"}],
                "success": [{"request_put": {"key": _b64(self.key), "value": _b64(value), "lease": lease_id}}],
                "failure": [{"request_range": {"key": _b64(self.key)}}],
            },
        )
        if not txn.get("succeeded"):
            self._post("/v3/lease/revoke", {"ID": lease_id})
            raise NotLeader(f"{node}: another leader holds the authority")
        epoch = int(txn["header"]["revision"])
        return Lease(node=node, epoch=epoch, lease_id=lease_id, key=self.key)

    def current(self) -> tuple[int, str] | None:
        """(epoch, holder node) of the current leader, or None when there is no leader. Raises AuthorityUnavailable."""
        r = self._post("/v3/kv/range", {"key": _b64(self.key)})
        kvs = r.get("kvs") or []
        if not kvs:
            return None
        kv = kvs[0]
        holder = json.loads(_unb64(kv["value"]))["node"]
        return int(kv["create_revision"]), holder

    def is_current(self, lease: Lease) -> bool:
        """True only if this lease's epoch is the current epoch. Raises AuthorityUnavailable when the quorum cannot answer."""
        now = self.current()
        return now is not None and now[0] == lease.epoch and now[1] == lease.node

    def require(self, lease: Lease) -> None:
        """Fail closed: raise unless this lease is still the authority. Use before every consequential action."""
        if not self.is_current(lease):
            raise NotLeader(f"{lease.node}: epoch {lease.epoch} is no longer the authority")

    def renew(self, lease: Lease) -> None:
        """Keep the lease alive. Raises NotLeader if the lease is gone, AuthorityUnavailable if the quorum cannot answer."""
        r = self._post("/v3/lease/keepalive", {"ID": lease.lease_id})
        result = r.get("result", r)
        if int(result.get("TTL", "0") or 0) <= 0:
            raise NotLeader(f"{lease.node}: lease {lease.lease_id} expired")

    def release(self, lease: Lease) -> None:
        self._post("/v3/lease/revoke", {"ID": lease.lease_id})


def executor_accepts(authority: Authority, authorization_epoch: int) -> bool:
    """The trusted executor's rule: accept only an authorization issued in the current epoch. Raises AuthorityUnavailable when the
    quorum cannot answer, so the executor refuses rather than guessing."""
    now = authority.current()
    return now is not None and now[0] == authorization_epoch


def wait_for_expiry(authority: Authority, lease: Lease, timeout: float = 30.0) -> None:
    """Block until the key of an un-renewed lease disappears."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if authority.current() is None:
            return
        time.sleep(0.5)
    raise TimeoutError("lease did not expire")
