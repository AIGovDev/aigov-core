"""Shared executable traces for formal/ApprovalLedger.tla, generated from TLC's graph, replayed against a real Core and PostgreSQL (R06, R10).

The real system: a three-member etcd quorum (the authority), one Core process that acquires the authority at startup, and the PostgreSQL
ledger (approval_consumptions, issued_authorizations). Each model step is executed through the Core's HTTP API:
  Acquire(n)                 start the Core of node n (it acquires the authority)
  Authorize(n,t,r,a,b)       inject the human approval a for tool call b, then POST the consequential request r with that approval
  RetrySame(n,t,r,a,b)       POST the same request again, with the same binding: the recorded authorization must come back as a duplicate
  RejectDifferentRetry(r,b)  POST request r again with another binding: refused
The observable state after each step is read from the authority (holder, epoch) and the ledger (consumed approvals and issued requests),
and compared with the model's state for that step.
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path

import psycopg
import pytest

from test_fencing_core_dpv import _authority, _start_core, quorum  # noqa: F401
from test_pg_multihost_http import TENANT, _consequential, _inject_approval, database  # noqa: F401

TRACES = Path(__file__).resolve().parents[2] / "formal" / "traces"
MODEL_TENANT = "tenant-a"


class Replay:
    def __init__(self, tmp: Path, db_url: str, cluster: str) -> None:
        self.tmp = tmp
        self.db_url = db_url
        self.cluster = cluster
        self.run = uuid.uuid4().hex[:8]
        self.core = None
        self.model_epoch = 0
        self.real_epoch = None
        self.holder = "none"
        self.injected: set[str] = set()
        self.records: dict[str, dict] = {}  # model request -> {"approval", "binding", "authorization_id", "tool"}
        self.migrated = False
        self.revoked: set[str] = set()

    def close(self) -> None:
        if self.core is not None:
            self.core.close()
            self.core = None

    def name(self, model: str, kind: str) -> str:
        return f"{model}-{self.run}" if kind else model

    def _authority_now(self):
        return _authority(self.cluster).current()

    def do_acquire(self, node: str):
        if self.core is not None:
            return "refused", "the Core is already running"
        try:
            self.core = _start_core(self.tmp, f"ledger-{self.run}", self.db_url, self.cluster, node, migrate=not self.migrated)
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

    def _post(self, event: str, tool: str, approval: str):
        status, body = self.core.post(_consequential(f"{event}-{uuid.uuid4().hex[:6]}", tool, approval))
        return status, body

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
        self.records[request] = {"approval": approval, "binding": binding, "authorization_id": auth["payload"]["authorization_id"],
                                 "event": event, "tool": tool, "approval_id": approval_id}
        return "accepted", None

    def do_retry_same(self, node: str, tenant: str, request: str, approval: str, binding: str):
        rec = self.records.get(request)
        if rec is None:
            return "refused", "no recorded authorization for this request"
        status, body = self.core.post(_consequential(rec["event"], rec["tool"], rec["approval_id"]))
        auth = body.get("execution_authorization") if isinstance(body, dict) else None
        if status == 200 and body.get("duplicate") is True and auth and auth["payload"]["authorization_id"] == rec["authorization_id"]:
            return "duplicate", None
        return "refused", f"the retry was not the recorded authorization: HTTP {status}"

    def do_reject_different_retry(self, request: str, binding: str):
        rec = self.records.get(request)
        if rec is None:
            return "refused", "no recorded authorization for this request"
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
            "authorizations": sorted([[req, MODEL_TENANT, rec["approval"], rec["binding"]] for req, rec in self.records.items()]),
        }


def _run(replay: Replay, trace: dict) -> list[tuple]:
    """Execute each step. A step whose expectation is "not-applicable" is not sent: the model says that case is not a retry at all."""
    problems = []
    for k, step in enumerate(trace["steps"]):
        action, expect, post = step["action"], step["expect"], step["post"]
        if expect != "not-applicable":
            name, _, rest = action.partition("(")
            args = rest.rstrip(")").split(",")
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


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_faithful_approval_trace_is_reproduced_step_by_step(tmp_path, database, quorum, scenario):  # noqa: F811
    trace = _traces("approval-faithful")[scenario]
    replay = Replay(tmp_path, database, quorum)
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
    replay = Replay(tmp_path, database, quorum)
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
    replay = Replay(tmp_path, database, quorum)
    try:
        assert replay.do_acquire("core-a") == ("accepted", None)
        assert replay.do_authorize("core-a", "tenant-a", "call-1", "approval-1", "binding-a") == ("accepted", None)
    finally:
        replay.close()
