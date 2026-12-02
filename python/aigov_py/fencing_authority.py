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

This module supplies quorum authority and signature/epoch verification. The Core binds the epoch into newly issued signed
authorizations, and the executor can verify it with ``authorization_accepted``. That check alone is not an atomic fence around an
external side effect: a target must also compare and persist the epoch in the same transaction as the mutation. The PostgreSQL
reference target in ``fenced_target.py`` does this; arbitrary external APIs without an epoch-conditional write remain unfenced and
must be refused in strict mode.
"""

from __future__ import annotations

import base64
import json
import time
from contextlib import contextmanager
from dataclasses import dataclass

import requests


class AuthorityUnavailable(RuntimeError):
    """The quorum could not answer. Callers must refuse to act as leader."""


class NotLeader(RuntimeError):
    """This node does not hold the current authority."""


class PromotionRefused(RuntimeError):
    """A promotion may not proceed: another promotion holds the gate, or a current primary is not recorded as fenced. Code
    ``promotion_refused``. Nothing is promoted when this is raised."""

    code = "promotion_refused"


class FenceRequired(NotLeader):
    """The authority's fence record does not allow a takeover: the authority is not initialized, or the previous holder has not
    been fenced. Code ``fence_required``. The fence is recorded with ``fence_current``; it is never implied by a lease revocation."""

    code = "fence_required"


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
        # The fence record (R-10): persistent, without a lease. states: fenced (a takeover may proceed), held (a holder has the
        # authority), fencing (a fence is being recorded: the lease is being revoked). The record names the holder's lease.
        self.gen_key = f"/aigov/{cluster}/gen"
        # Per-node fence records (R-10, promotion): one key per node, written only after the node is physically fenced, and cleared when
        # the node becomes a primary or rejoins as a standby. The promotion gate is a lock with a lease, so a promotion that crashes
        # releases it when the lease expires; the node records persist.
        self.node_prefix = f"/aigov/{cluster}/node/"
        self.promotion_key = f"/aigov/{cluster}/promotion"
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

    def initialize(self) -> bool:
        """Create the fence record in the fenced state, once per cluster. Returns False when it already exists. Without a record no
        authority can be acquired (``FenceRequired``), so a cluster without one cannot be taken over by accident."""
        txn = self._post(
            "/v3/kv/txn",
            {
                "compare": [{"key": _b64(self.gen_key), "target": "CREATE", "result": "EQUAL", "create_revision": "0"}],
                "success": [{"request_put": {"key": _b64(self.gen_key), "value": _b64(json.dumps({"state": "fenced", "lease": None}))}}],
                "failure": [],
            },
        )
        return bool(txn.get("succeeded"))

    def fence_record(self) -> tuple[str, str | None, int] | None:
        """(state, lease id, mod revision) of the fence record, or None when it was never initialized. Raises AuthorityUnavailable."""
        r = self._post("/v3/kv/range", {"key": _b64(self.gen_key)})
        kvs = r.get("kvs") or []
        if not kvs:
            return None
        record = json.loads(_unb64(kvs[0]["value"]))
        return str(record["state"]), (str(record["lease"]) if record.get("lease") else None), int(kvs[0]["mod_revision"])

    def _lease_alive(self, lease_id: str) -> bool:
        r = self._post("/v3/lease/timetolive", {"ID": lease_id})
        return int(r.get("TTL", "-1") or -1) > 0

    def acquire(self, node: str) -> Lease:
        """Become leader. Mechanical fence check (R-10): the fence record must be ``fenced``, so the previous holder's lease was revoked
        AND its fence was recorded. The record changes in the same transaction as the leadership (compare-and-set on its revision), so a
        concurrent acquire or fence cannot interleave. Raises FenceRequired, or NotLeader when another node holds authority."""
        record = self.fence_record()
        if record is None:
            raise FenceRequired("the authority is not initialized (run initialize() once per cluster)")
        state, _, mod = record
        if state != "fenced":
            raise FenceRequired(f"the fence record is {state!r}: the previous holder has not been fenced")
        grant = self._post("/v3/lease/grant", {"TTL": str(self.ttl)})
        lease_id = str(grant["ID"])
        value = json.dumps({"node": node})
        txn = self._post(
            "/v3/kv/txn",
            {
                "compare": [
                    {"key": _b64(self.key), "target": "CREATE", "result": "EQUAL", "create_revision": "0"},
                    {"key": _b64(self.gen_key), "target": "MOD", "result": "EQUAL", "mod_revision": str(mod)},
                ],
                "success": [
                    {"request_put": {"key": _b64(self.key), "value": _b64(value), "lease": lease_id}},
                    {"request_put": {"key": _b64(self.gen_key), "value": _b64(json.dumps({"state": "held", "lease": lease_id, "node": node}))}},
                ],
                "failure": [{"request_range": {"key": _b64(self.key)}}],
            },
        )
        if not txn.get("succeeded"):
            self._post("/v3/lease/revoke", {"ID": lease_id})
            raise NotLeader(f"{node}: another leader holds the authority, or the fence record changed")
        epoch = int(txn["header"]["revision"])
        return Lease(node=node, epoch=epoch, lease_id=lease_id, key=self.key)

    def _gen_full(self) -> tuple[dict, int] | None:
        r = self._post("/v3/kv/range", {"key": _b64(self.gen_key)})
        kvs = r.get("kvs") or []
        if not kvs:
            return None
        return json.loads(_unb64(kvs[0]["value"])), int(kvs[0]["mod_revision"])

    def _put_gen(self, expected_mod: int, record: dict, *, what: str) -> None:
        txn = self._post(
            "/v3/kv/txn",
            {
                "compare": [{"key": _b64(self.gen_key), "target": "MOD", "result": "EQUAL", "mod_revision": str(expected_mod)}],
                "success": [{"request_put": {"key": _b64(self.gen_key), "value": _b64(json.dumps(record))}}],
                "failure": [],
            },
        )
        if not txn.get("succeeded"):
            raise NotLeader(f"the fence record changed during {what}; retry from the current state")

    def begin_fence(self) -> bool:
        """FenceBegin: the record leaves ``held``. Returns False when the record is already fencing or fenced (idempotent)."""
        got = self._gen_full()
        if got is None:
            raise FenceRequired("the authority is not initialized (run initialize() once per cluster)")
        record, mod = got
        if record["state"] != "held":
            return False
        self._put_gen(mod, {"state": "fencing", "lease": record.get("lease"), "node": record.get("node")}, what="beginning the fence")
        return True

    def end_fence(self) -> bool:
        """FenceEnd: the record becomes ``fenced`` only when the holder's lease is gone AND the holder's node is recorded as fenced
        (``record_node_fenced``). Returns False when already fenced. Raises NotLeader when the lease is still alive or the fence has not
        begun, and FenceRequired when the holder's node is not recorded: a takeover is never enabled by a lease revocation alone."""
        got = self._gen_full()
        if got is None:
            raise FenceRequired("the authority is not initialized (run initialize() once per cluster)")
        record, mod = got
        if record["state"] == "fenced":
            return False
        if record["state"] != "fencing":
            raise NotLeader(f"the fence has not begun (record is {record['state']!r})")
        lease_id = record.get("lease")
        if lease_id is not None and self._lease_alive(str(lease_id)):
            raise NotLeader("the holder's lease is still alive; revoke it before the fence ends")
        node = record.get("node")
        if node is None or not self.node_fenced(str(node)):
            raise FenceRequired(f"the holder {node!r} is not recorded as fenced")
        self._put_gen(mod, {"state": "fenced", "lease": None, "node": None}, what="completing the fence")
        return True

    def fence_current(self) -> bool:
        """Record the fence of the current holder: begin, revoke its lease if it is still alive, then end. The caller must have
        physically stopped the holder and recorded it (``record_node_fenced``) first: the record refuses the end otherwise. Idempotent
        and resumable. Returns False when the record is already fenced. Raises FenceRequired without an initialized record or a recorded
        node, NotLeader when the record changed concurrently, AuthorityUnavailable without a quorum."""
        got = self._gen_full()
        if got is None:
            raise FenceRequired("the authority is not initialized (run initialize() once per cluster)")
        if got[0]["state"] == "fenced":
            return False
        self.begin_fence()
        record, _ = self._gen_full()  # type: ignore[misc]
        lease_id = record.get("lease")
        if lease_id is not None and self._lease_alive(str(lease_id)):
            self._post("/v3/lease/revoke", {"ID": str(lease_id)})
        return self.end_fence()

    # --- per-node fence records and the promotion gate (R-10) -----------------------------------------------------------------

    def record_node_fenced(self, node: str) -> None:
        """RecordFence: the node is recorded as fenced. The caller must have stopped the node and confirmed the stop; this method
        cannot check the physical state, and that is why it is called only by ``failover.fence_former``, after the fencer confirms."""
        self._post("/v3/kv/put", {"key": _b64(self.node_prefix + node + "/fenced"), "value": _b64(json.dumps({"fenced": True}))})

    def node_fenced(self, node: str) -> bool:
        """True when the node's fence record exists. Raises AuthorityUnavailable without a quorum."""
        r = self._post("/v3/kv/range", {"key": _b64(self.node_prefix + node + "/fenced")})
        kvs = r.get("kvs") or []
        return bool(kvs) and bool(json.loads(_unb64(kvs[0]["value"])).get("fenced"))

    def clear_node_fenced(self, node: str) -> None:
        """Clear the node's record: it is a writable primary (after a promotion) or a standby again (after a rejoin)."""
        self._post("/v3/kv/deleterange", {"key": _b64(self.node_prefix + node + "/fenced")})

    @contextmanager
    def promotion_gate(self, candidate: str, others: list[str]):
        """The promotion gate. Exclusive: a lock with a lease, created only when absent, so two promotions cannot interleave. Inside
        the gate every node in ``others`` (the current primaries other than the candidate) must be recorded as fenced, or the promotion
        is refused. The lock is released when the block ends, and by lease expiry if this process dies inside the block."""
        grant = self._post("/v3/lease/grant", {"TTL": str(self.ttl)})
        lease_id = str(grant["ID"])
        txn = self._post(
            "/v3/kv/txn",
            {
                "compare": [{"key": _b64(self.promotion_key), "target": "CREATE", "result": "EQUAL", "create_revision": "0"}],
                "success": [{"request_put": {"key": _b64(self.promotion_key),
                                             "value": _b64(json.dumps({"candidate": candidate})), "lease": lease_id}}],
                "failure": [],
            },
        )
        if not txn.get("succeeded"):
            self._release_lease(lease_id)
            raise PromotionRefused(f"{candidate}: another promotion holds the gate")
        try:
            for m in others:
                if not self.node_fenced(m):
                    raise PromotionRefused(f"{candidate}: the current primary {m!r} is not recorded as fenced")
            yield
        finally:
            self._release_lease(lease_id)

    def _release_lease(self, lease_id: str) -> None:
        try:
            self._post("/v3/lease/revoke", {"ID": lease_id})
        except AuthorityUnavailable:
            pass  # without the quorum the lease expires by itself; the gate is then released by its TTL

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
        """Give the lease up. A lease that already expired (etcd: ``requested lease not found``) is released: it no longer grants
        anything, which is what a release means. Any other refusal, including no quorum, is raised (fail closed)."""
        try:
            self._post("/v3/lease/revoke", {"ID": lease.lease_id})
        except AuthorityUnavailable as exc:
            if "requested lease not found" not in str(exc):
                raise

    def revoke_current(self) -> bool:
        """Revoke the current holder's lease, so the leader key is removed. This does NOT record a fence: the authority stays in the
        state that refuses a takeover (``FenceRequired``) until ``fence_current`` records it. Use ``fence_current`` to fence a holder.
        Idempotent: returns False when there is nothing to revoke. Raises AuthorityUnavailable when the quorum cannot answer."""
        r = self._post("/v3/kv/range", {"key": _b64(self.key)})
        kvs = r.get("kvs") or []
        if not kvs:
            return False
        lease_id = str(int(kvs[0].get("lease", "0") or 0))
        if lease_id == "0":
            return False
        try:
            self._post("/v3/lease/revoke", {"ID": lease_id})
        except AuthorityUnavailable as exc:
            # The lease expired between the read and the revocation: it is gone, which is what a revocation means. Any other
            # refusal is still raised (fail closed).
            if "requested lease not found" not in str(exc):
                raise
        return True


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


AUTHORIZATION_DOMAIN = b"aigov.execution_authorization.v1\x00"


def authorization_accepted(authority: Authority, signed: dict, pinned_public_key_b64: str) -> bool:
    """The trusted executor's acceptance rule for a signed execution authorization.

    Accepted only if all of these hold:
    1. The signature verifies with the executor's pinned public key over the Core's signed message (domain prefix plus canonical payload).
       The message includes ``fencing_epoch`` when the payload carries it, so the epoch cannot be altered without breaking the signature.
    2. The payload carries a ``fencing_epoch`` and it equals the current authority epoch, read from the quorum.
    3. Any failure to read the quorum raises AuthorityUnavailable (not False, not True): the executor refuses rather than guesses.

    Historical authorizations without an epoch are not accepted for new execution, but their signatures still verify (see
    ``verify_signature_only``)."""
    from base64 import b64decode

    from nacl.exceptions import BadSignatureError
    from nacl.signing import VerifyKey

    from aigov_py.canonical_json import canonical_bytes

    payload = signed["payload"]
    try:
        VerifyKey(b64decode(pinned_public_key_b64)).verify(
            AUTHORIZATION_DOMAIN + canonical_bytes(payload), b64decode(signed["signature"])
        )
    except (BadSignatureError, ValueError):
        return False
    epoch = payload.get("fencing_epoch")
    # A plain integer epoch. bool is a subclass of int in Python (True == 1), and epochs start at 1 (the Core issues from 1).
    if type(epoch) is not int or epoch < 1:
        return False
    current = authority.current()  # raises AuthorityUnavailable when the quorum cannot answer
    return current is not None and current[0] == epoch


def verify_signature_only(signed: dict, pinned_public_key_b64: str) -> bool:
    """Historical signature check: confirms who signed the bytes, and does not decide whether the authorization may execute now."""
    from base64 import b64decode

    from nacl.exceptions import BadSignatureError
    from nacl.signing import VerifyKey

    from aigov_py.canonical_json import canonical_bytes

    try:
        VerifyKey(b64decode(pinned_public_key_b64)).verify(
            AUTHORIZATION_DOMAIN + canonical_bytes(signed["payload"]), b64decode(signed["signature"])
        )
        return True
    except (BadSignatureError, ValueError):
        return False
