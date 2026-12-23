"""Shared executable traces for formal/ApprovalLedger.tla, generated from TLC's graph, replayed against real Core processes (R06, R10, R-9).

The real system: a three-member etcd quorum (the authority), Core processes in registry mode (the execution signing key comes from a
signed key registry whose head is anchored in PostgreSQL), signed policy bundles, and the PostgreSQL ledger (approval_consumptions,
issued_authorizations). Each model step is executed through the real system:
  Acquire(n)                 start the Core of node n (it acquires the authority under the current policy and the registry)
  Authorize(n,t,r,a,b)       inject the human approval a for tool call b, then POST the consequential request r with that approval
  RetrySame(n,t,r,a,b)       POST the same request again, with the same binding: Core confirms the committed duplicate without reissuing authorization
  RejectDifferentRetry(r,b)  POST request r again with another binding: refused
  RevokeApproval(a)          withdraw the approval through the ledger
  RotateKey(k)               a signed registry rotation of the active execution key to k (the successor is registered first)
  RevokeKey(k)               a signed registry revocation of key k
  LoseAuthority              the holder's Core is stopped and its authority is fenced (the lease is revoked and the fence is recorded)
  ActivatePolicy(p)          the signed policy revision p becomes the one a Core starts under. A policy only takes effect at a start.
  TransferAuthority(n)       the holder is fenced and stopped, and the Core of node n acquires the authority

The observable state after each step is read from the authority (holder, epoch), the ledger (consumed approvals and issued requests),
and the authorizations returned by the Core (policy revision and signing key), and compared with the model's state for that step.

Vocabulary. The model's keys are key-a and key-b. The governance fixture registers the bootstrap key as "exe-1", so model key-a is
registry kid exe-1, and model key-b is registry kid key-b. The model's policy revisions are the bundle versions policy-1 and policy-2.
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path

import psycopg
import pytest

from aigov_py import fencing_authority as fa
from test_fencing_core_dpv import ENDPOINTS, _authority, _fencing_env, _revoke_leader, quorum  # noqa: F401
from test_governance_http import STAGING, Governance
from test_pg_multihost_http import TENANT, Core, _consequential, _inject_approval, database  # noqa: F401

TRACES = Path(__file__).resolve().parents[2] / "formal" / "traces"
MODEL_TENANT = "tenant-a"
KID_OF = {"key-a": "exe-1", "key-b": "key-b"}  # model key -> registry kid
KEY_OF = {kid: key for key, kid in KID_OF.items()}  # registry kid -> model key
VERSION_OF = {"policy-1": "1", "policy-2": "2"}  # model policy revision -> bundle version (the Core requires an integer)
POLICY_OF = {version: policy for policy, version in VERSION_OF.items()}


class Replay:
    def __init__(self, tmp: Path, db_url: str, cluster: str, gov: Governance) -> None:
        self.tmp = tmp
        self.db_url = db_url
        self.cluster = cluster
        self.gov = gov
        self.run = uuid.uuid4().hex[:8]
        self.core = None
        self.started = 0
        self.model_epoch = 0
        self.real_epoch = None
        self.holder = "none"
        self.injected: set[str] = set()
        self.records: dict[str, dict] = {}  # model request -> {"approval", "binding", "authorization_id", "tool", "policy", "key", ...}
        self.migrated = False
        self.revoked: set[str] = set()
        self.policy = "policy-1"
        self.active_key = "key-a"
        self.kids = {"exe-1"}  # registry kids whose seeds exist (the successor appears after a rotation)
        self.host = tmp / "host"
        self.bundles = {p: gov.issuer.bundle(tmp / f"{p}.json", VERSION_OF[p]) for p in VERSION_OF}
        self.registry_env = self._publish()

    def _publish(self) -> dict:
        """Copy the registry snapshot, its log, the trust file, and the seeds this host may use. Called again after each registry change."""
        return self.gov.registry.publish(self.host, sorted(self.kids))

    def _env(self) -> dict:
        return {
            **STAGING,
            # These formal traces predate signed v2 approvals and intentionally replay legacy records.
            "AIGOV_APPROVAL_ALLOW_LEGACY": "1",
            "AIGOV_POLICY_BUNDLE_FILE": str(self.bundles[self.policy]),
            "AIGOV_POLICY_TRUST_ED25519_JSON": self.gov.issuer.trust_env(),
            **self.registry_env,
        }

    def close(self) -> None:
        if self.core is not None:
            self.core.close()
            self.core = None

    def _start(self, node: str, migrate: bool):
        """Start the Core of `node` with the fencing, registry and policy settings of this replay."""
        fa.Authority(ENDPOINTS, cluster=self.cluster).initialize()
        self.started += 1
        env = {**_fencing_env(self.cluster, node), **self._env()}
        return Core(self.tmp, f"ledger-{self.run}-{node}-{self.started}", db_url=self.db_url, migrate=migrate, extra_env=env)

    def _authority_now(self):
        return _authority(self.cluster).current()

    # --- actions -------------------------------------------------------------------------------------------------------------------

    def do_acquire(self, node: str):
        if self.core is not None:
            return "refused", "the Core is already running"
        try:
            self.core = self._start(node, migrate=not self.migrated)
        except RuntimeError as exc:
            return "refused", f"the Core did not start: {exc}"
        self.migrated = True
        cur = self._authority_now()
        if cur is None or cur[1] != node:
            return "refused", "the authority is not held by this node"
        self.model_epoch += 1
        self.real_epoch = cur[0]
        self.holder = node
        return "accepted", None

    def do_authorize(self, node: str, tenant: str, request: str, approval: str, binding: str):
        if self.core is None or self.holder != node:
            return "refused", "this node does not hold the authority"
        approval_id = f"{approval}-{self.run}"
        tool = f"{binding}-{self.run}"
        if approval not in self.injected:
            _inject_approval(self.db_url, approval_id, tool)
            self.injected.add(approval)
        event = f"{request}-{self.run}"
        status, body = self.core.post(_consequential(event, tool, approval_id))
        auth = body.get("execution_authorization") if isinstance(body, dict) else None
        if status != 200 or not auth:
            return "refused", f"HTTP {status}"
        payload = auth["payload"]
        self.records[request] = {"approval": approval, "binding": binding, "authorization_id": payload["authorization_id"],
                                 "record_hash": body.get("record_hash"),
                                 "event": event, "tool": tool, "approval_id": approval_id,
                                 "policy": POLICY_OF.get(payload.get("policy_revision"), payload.get("policy_revision")),
                                 "key": KEY_OF.get(payload.get("signing_key_id"), payload.get("signing_key_id"))}
        return "accepted", None

    def do_retry_same(self, node: str, tenant: str, request: str, approval: str, binding: str):
        rec = self.records.get(request)
        if rec is None:
            return "refused", "no recorded authorization for this request"
        if self.core is None:
            return "refused", "no Core is running"
        status, body = self.core.post(_consequential(rec["event"], rec["tool"], rec["approval_id"]))
        auth = body.get("execution_authorization") if isinstance(body, dict) else None
        if status == 200 and body.get("duplicate") is True and not auth and body.get("record_hash") == rec["record_hash"]:
            return "duplicate", None
        return "refused", f"the retry was not the recorded authorization: HTTP {status} {body}"

    def do_reject_different_retry(self, request: str, binding: str):
        rec = self.records.get(request)
        if rec is None:
            return "refused", "no recorded authorization for this request"
        if self.core is None:
            return "refused", "no Core is running"
        tool = f"{binding}-{self.run}"
        status, body = self.core.post(_consequential(rec["event"], tool, rec["approval_id"]))
        if status != 200 or not (isinstance(body, dict) and body.get("execution_authorization")):
            return "refused", f"HTTP {status}"
        return "accepted", "a retry with another binding was answered with an authorization"

    def do_revoke_approval(self, approval: str):
        """Withdraw a human approval through the same ledger path the Core reads. The approval is recorded first if it is not yet."""
        from test_pg_multihost_http import _inject_event, _revocation  # noqa: PLC0415

        approval_id = f"{approval}-{self.run}"
        if approval not in self.injected:
            # Bound to the same tool call the later authorization uses, so a refusal can only come from the revocation.
            _inject_approval(self.db_url, approval_id, f"binding-a-{self.run}")
            self.injected.add(approval)
        _inject_event(self.db_url, _revocation(f"revoke-{approval}-{self.run}", approval_id))
        self.revoked.add(approval)
        return "accepted", None

    def do_rotate_key(self, key: str):
        """A signed registry rotation of the active key to `key`: the successor is registered, then the active key is retired."""
        try:
            self.gov.registry.rotate(KID_OF[self.active_key], KID_OF[key])
        except Exception as exc:  # noqa: BLE001 - the registry refusal is the observed outcome
            return "refused", f"the registry refused the rotation: {exc}"
        self.kids.add(KID_OF[key])
        self.registry_env = self._publish()
        self.active_key = key
        return "accepted", None

    def do_revoke_key(self, key: str):
        try:
            self.gov.registry.revoke(KID_OF[key])
        except Exception as exc:  # noqa: BLE001
            return "refused", f"the registry refused the revocation: {exc}"
        self.registry_env = self._publish()
        return "accepted", None

    def do_lose_authority(self):
        """The holder stops: its Core is closed, and the authority is fenced so that the next acquisition may proceed (R-10)."""
        if self.core is None:
            return "refused", "no holder"
        self.core.close()
        self.core = None
        try:
            _revoke_leader(self.cluster)
        except Exception as exc:  # noqa: BLE001
            return "refused", f"the fence could not be recorded: {exc}"
        self.holder = "none"
        return "accepted", None

    def do_activate_policy(self, policy: str):
        """A policy takes effect at a Core start, so it can be activated only while no Core runs (the model's guard)."""
        if self.core is not None:
            return "refused", "a Core is running: a policy changes only at a start"
        self.policy = policy
        return "accepted", None

    def do_transfer(self, node: str):
        """The holder is stopped and fenced, and the Core of `node` acquires the authority."""
        if self.core is None:
            return "refused", "no holder"
        outcome, detail = self.do_lose_authority()
        if outcome != "accepted":
            return outcome, detail
        return self.do_acquire(node)

    def observe(self) -> dict:
        cur = self._authority_now()
        with psycopg.connect(self.db_url, autocommit=True) as c:
            consumed = sorted({r[0].rsplit(f"-{self.run}", 1)[0] for r in c.execute(
                "select approval_event_id from approval_consumptions where tenant_id = %s", (TENANT,)).fetchall()
                if r[0].endswith(f"-{self.run}")})
            issued = sorted({r[0].rsplit(f"-{self.run}", 1)[0] for r in c.execute(
                "select event_id from issued_authorizations where tenant_id = %s", (TENANT,)).fetchall()
                if r[0].endswith(f"-{self.run}")})
        return {
            "holder": self.holder if cur is not None else "__no_leader__",
            "epoch": self.model_epoch,
            "consumed": consumed,
            "issued": issued,
            "authorizations": sorted([[req, MODEL_TENANT, rec["approval"], rec["binding"], rec["policy"], rec["key"]]
                                      for req, rec in self.records.items()]),
        }


def _run(replay: Replay, trace: dict) -> list[tuple]:
    """Execute each step. A step whose expectation is "not-applicable" is not sent: the model says that case is not a retry at all."""
    problems = []
    for k, step in enumerate(trace["steps"]):
        action, expect, post = step["action"], step["expect"], step["post"]
        if expect != "not-applicable":
            name, _, rest = action.partition("(")
            args = rest.rstrip(")").split(",") if rest else []
            if name == "Acquire":
                outcome, detail = replay.do_acquire(args[0])
            elif name == "Authorize":
                outcome, detail = replay.do_authorize(*args)
            elif name == "RetrySame":
                outcome, detail = replay.do_retry_same(*args)
            elif name == "RejectDifferentRetry":
                outcome, detail = replay.do_reject_different_retry(*args)
            elif name == "RevokeApproval":
                outcome, detail = replay.do_revoke_approval(args[0])
            elif name == "RotateKey":
                outcome, detail = replay.do_rotate_key(args[0])
            elif name == "RevokeKey":
                outcome, detail = replay.do_revoke_key(args[0])
            elif name == "LoseAuthority":
                outcome, detail = replay.do_lose_authority()
            elif name == "ActivatePolicy":
                outcome, detail = replay.do_activate_policy(args[0])
            elif name == "TransferAuthority":
                outcome, detail = replay.do_transfer(args[0])
            else:
                raise ValueError(f"no implementation mapping for {action}")
            if outcome != expect:
                problems.append((k, "outcome", f"{action}: model expects {expect}, implementation {outcome}: {detail}"))
                break
        observed = replay.observe()
        if observed != post:
            diffs = {key: (post.get(key), observed.get(key)) for key in post if post.get(key) != observed.get(key)}
            problems.append((k, "state", f"after {action}: {diffs}"))
            break
    return problems


def _traces(name: str) -> dict:
    return {t["name"]: t for t in json.loads((TRACES / f"{name}.json").read_text())["traces"]}


SCENARIOS = sorted(_traces("approval-faithful"))


def _replay(tmp_path: Path, database: str, quorum: str) -> Replay:  # noqa: F811
    gov = Governance(tmp_path / "gov", database)
    return Replay(tmp_path, database, quorum, gov)


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_faithful_approval_trace_is_reproduced_step_by_step(tmp_path, database, quorum, scenario):  # noqa: F811
    trace = _traces("approval-faithful")[scenario]
    replay = _replay(tmp_path, database, quorum)
    try:
        problems = _run(replay, trace)
    finally:
        replay.close()
    assert problems == [], problems


def test_a_reused_approval_mutant_is_detected_where_the_faithful_model_refuses(tmp_path, database, quorum):  # noqa: F811
    """Negative control. The mutant allows an approval that is already consumed to authorize again. The Core must refuse, and the replay
    must report that refusal at the probe where the mutant predicted acceptance."""
    trace = _traces("approval-m-reuse")["single_consumption_then_retries"]
    probe = [s["index"] for s in trace["steps"] if s["expect"] == "accepted" and s["kind"] == "probe"]
    assert len(probe) == 1, probe
    replay = _replay(tmp_path, database, quorum)
    try:
        problems = _run(replay, trace)
    finally:
        replay.close()
    assert problems, "the replay did not detect the reused-approval mutant"
    step, kind, detail = problems[0]
    assert kind == "outcome" and step == probe[0], problems[0]
    assert "model expects accepted, implementation refused" in detail, detail


def test_without_the_revocation_the_same_authorization_is_accepted(tmp_path, database, quorum):  # noqa: F811
    """Negative control for the revocation scenario: the approval bound to binding-a authorizes once when it is not revoked. The refusal in
    revoked_approval_cannot_authorize is therefore caused by the revocation, not by the binding."""
    replay = _replay(tmp_path, database, quorum)
    try:
        assert replay.do_acquire("core-a") == ("accepted", None)
        assert replay.do_authorize("core-a", "tenant-a", "call-1", "approval-1", "binding-a") == ("accepted", None)
    finally:
        replay.close()


def test_without_the_key_revocation_the_same_key_authorizes(tmp_path, database, quorum):  # noqa: F811
    """Negative control for RevokeKey: the same authorization, without the revocation, is accepted and records the active key (model key-a,
    registry kid exe-1). The refusal in revoked_active_key_cannot_authorize is therefore caused by the revocation."""
    replay = _replay(tmp_path, database, quorum)
    try:
        assert replay.do_acquire("core-a") == ("accepted", None)
        assert replay.do_authorize("core-a", "tenant-a", "call-1", "approval-1", "binding-a") == ("accepted", None)
        assert replay.records["call-1"]["key"] == "key-a"
        assert replay.records["call-1"]["policy"] == "policy-1"
    finally:
        replay.close()


def test_a_takeover_without_fencing_the_former_holder_is_refused_by_the_implementation(tmp_path, database, quorum):  # noqa: F811
    """The model's TransferAuthority carries no fencing precondition; the implementation requires one (R-10, RequireFence in
    FencedAuthority.tla). Stopping the holder without fencing it, the next node is refused. The replay therefore performs the fence
    inside TransferAuthority, and this test records the refusal the model does not represent."""
    replay = _replay(tmp_path, database, quorum)
    try:
        assert replay.do_acquire("core-a") == ("accepted", None)
        replay.core.close()
        replay.core = None
        outcome, detail = replay.do_acquire("core-b")
        assert outcome == "refused", detail
    finally:
        replay.close()
