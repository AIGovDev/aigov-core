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
from dataclasses import dataclass

import requests


class AuthorityUnavailable(RuntimeError):
    """The quorum could not answer. Callers must refuse to act as leader."""


class NotLeader(RuntimeError):
    """This node does not hold the current authority."""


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

    def _put_record(self, expected_mod: int, state: str, lease: str | None, *, what: str) -> None:
        """Compare-and-set of the fence record: refused (NotLeader) when the record changed since it was read."""
        txn = self._post(
            "/v3/kv/txn",
            {
                "compare": [{"key": _b64(self.gen_key), "target": "MOD", "result": "EQUAL", "mod_revision": str(expected_mod)}],
                "success": [{"request_put": {"key": _b64(self.gen_key), "value": _b64(json.dumps({"state": state, "lease": lease}))}}],
                "failure": [],
            },
        )
        if not txn.get("succeeded"):
            raise NotLeader(f"the fence record changed during {what}; retry from the current state")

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
                    {"request_put": {"key": _b64(self.gen_key), "value": _b64(json.dumps({"state": "held", "lease": lease_id}))}},
                ],
                "failure": [{"request_range": {"key": _b64(self.key)}}],
            },
        )
        if not txn.get("succeeded"):
            self._post("/v3/lease/revoke", {"ID": lease_id})
            raise NotLeader(f"{node}: another leader holds the authority, or the fence record changed")
        epoch = int(txn["header"]["revision"])
        return Lease(node=node, epoch=epoch, lease_id=lease_id, key=self.key)

    def fence_current(self) -> bool:
        """Record the fence of the current holder: fencing, revoke its lease, then fenced. Idempotent and resumable: an interrupted
        fence is finished by calling this again (the record stays ``fencing``, which refuses every takeover until it completes).
        Returns False when the record is already fenced. The caller must have physically stopped the former holder first; the
        record does not do that. Raises NotLeader when the record changed concurrently, AuthorityUnavailable without a quorum."""
        record = self.fence_record()
        if record is None:
            raise FenceRequired("the authority is not initialized (run initialize() once per cluster)")
        state, lease_id, mod = record
        if state == "fenced":
            return False
        if state == "held":
            self._put_record(mod, "fencing", lease_id, what="fencing")
            record = self.fence_record()
            state, lease_id, mod = record  # type: ignore[misc]
        if lease_id is not None and self._lease_alive(lease_id):
            self._post("/v3/lease/revoke", {"ID": lease_id})
        if lease_id is not None and self._lease_alive(lease_id):
            raise NotLeader("the holder's lease is still alive after revocation")
        self._put_record(mod, "fenced", lease_id, what="completing the fence")
        return True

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
        self._post("/v3/lease/revoke", {"ID": lease_id})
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
