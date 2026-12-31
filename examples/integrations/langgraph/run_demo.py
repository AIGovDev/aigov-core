"""One real LangGraph interrupt/resume write path using native AIGov Core."""

from __future__ import annotations

# UNAVAILABLE under the hybrid authorization contract. This example uses the retired approval, authorization or key path.
# It stops before doing anything. Status and the migration plan: examples/HYBRID_CONTRACT_STATUS.md.
raise ImportError("unavailable under the hybrid authorization contract: see examples/HYBRID_CONTRACT_STATUS.md")

import argparse
import json
import os
import signal
import sqlite3
import tempfile
from pathlib import Path
from typing import Any, TypedDict
from uuid import uuid4

# Never send synthetic prompts/arguments or operator metadata to a hosted tracer.
os.environ["LANGSMITH_TRACING"] = "false"
os.environ["LANGCHAIN_TRACING_V2"] = "false"

from aigov_py.trusted import (
    CoreDecision,
    Decision,
    Integration,
    IntegrationConfig,
    Tool,
    migrate,
    start_core,
)
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, interrupt

TOOL = "resolve_ticket"
TICKET = "T-17"


class State(TypedDict, total=False):
    ticket_id: str
    request_status: str
    decision: str
    reason: str
    executed: bool
    receipt_recorded: bool


def snapshot(store: Path) -> tuple[str, int, str]:
    """Independent environment readback: never call or trust the graph or executor."""
    with sqlite3.connect(store) as db:
        state = db.execute(
            "SELECT state FROM tickets WHERE id = ?", (TICKET,)
        ).fetchone()[0]
        other = db.execute("SELECT state FROM tickets WHERE id = 'T-18'").fetchone()[0]
        count = db.execute("SELECT COUNT(*) FROM effects").fetchone()[0]
    return state, count, other


def initialize(store: Path, initial: str) -> None:
    with sqlite3.connect(store) as db:
        db.execute("CREATE TABLE tickets(id TEXT PRIMARY KEY, state TEXT NOT NULL)")
        db.execute("CREATE TABLE effects(id TEXT PRIMARY KEY)")
        db.executemany(
            "INSERT INTO tickets VALUES (?, ?)",
            [(TICKET, initial), ("T-18", "pending")],
        )


def performer_for(store: Path):
    # The only state-mutating operation, registered exclusively with the SDK executor.
    def perform(tool: str, args: dict[str, Any], execution_id: str) -> dict[str, Any]:
        if tool != TOOL:
            raise ValueError("unregistered performer")
        with sqlite3.connect(store) as db:
            changed = db.execute(
                "UPDATE tickets SET state = 'resolved' WHERE id = ? AND state = 'pending'",
                (args["ticket_id"],),
            ).rowcount
            if changed:
                db.execute("INSERT INTO effects VALUES (?)", (execution_id,))
        return {"success": True, "data": {"changed": bool(changed)}}

    return perform


class GovernedTicketGraph:
    """One graph/run, keeping the real approval binding in host-owned memory.

    Request and interrupt are separate nodes: a resume re-enters the interrupt
    node, never replays the prior Core approval-request node. No signed token,
    approval event ID, key, or executor object is in model/graph state.
    """

    def __init__(self, integration: Integration):
        self.integration = integration
        self.dispatch_integration = integration
        self.call_id = str(uuid4())
        self.original_args: dict[str, str] | None = None
        self.request: CoreDecision | None = None
        self.review: CoreDecision | None = None
        self.authorization: dict | None = None
        self.thread = {"configurable": {"thread_id": str(uuid4())}}
        builder = StateGraph(State)
        builder.add_node("request", self._request)
        builder.add_node("await_review", self._pause)
        builder.add_node("dispatch", self._dispatch)
        builder.add_edge(START, "request")
        builder.add_conditional_edges(
            "request", self._route, {"pause": "await_review", "end": END}
        )
        builder.add_edge("await_review", "dispatch")
        builder.add_edge("dispatch", END)
        self.graph = builder.compile(checkpointer=InMemorySaver())

    def _request(self, state: State) -> dict:
        if self.request is not None:
            raise RuntimeError("One request per host-owned graph run")
        self.original_args = {"ticket_id": state["ticket_id"]}
        self.request = self.integration.request_approval(
            TOOL, self.original_args, self.call_id
        )
        return {"request_status": self.request.decision.value}

    def _route(self, state: State) -> str:
        # A recorded request is not an execution authorization.
        return (
            "pause"
            if (
                self.request
                and self.request.decision is Decision.ALLOW
                and self.request.event_id
            )
            else "end"
        )

    def _pause(self, state: State) -> dict:
        # No Core call or performer before interrupt: this node re-runs on resume.
        # The return value deliberately grants no authority.
        interrupt(
            {
                "tool": TOOL,
                "ticket_id": state["ticket_id"],
                "requires_human_review": True,
            }
        )
        return {}

    def record_review(self, approved: bool) -> CoreDecision:
        # Operator-only entry point: actual separately authenticated Core approval.
        if (
            self.request is None
            or self.original_args is None
            or self.review is not None
        ):
            raise RuntimeError("No outstanding request or already reviewed")
        self.review = self.integration.approve(
            "lead",
            self.request,
            TOOL,
            self.original_args,
            self.call_id,
            approve=approved,
        )
        return self.review

    def _dispatch(self, state: State) -> dict:
        # Any checkpoint-modified arguments still have to match Core's signed binding.
        args = {"ticket_id": state["ticket_id"]}
        approval_event_id = (
            self.review.event_id
            if self.review and self.review.decision is Decision.ALLOW
            else ""
        )
        # Even a malicious raw Command(resume=True) cannot get approval credentials.
        decision = self.dispatch_integration.call(
            TOOL, args, self.call_id, approval_event_id or ""
        )
        result: dict[str, Any] = {
            "decision": decision.decision.value,
            "reason": decision.reason,
            "executed": False,
            "receipt_recorded": False,
        }
        if decision.decision is Decision.ALLOW and decision.authorization:
            self.authorization = decision.authorization
            outcome = self.dispatch_integration.execute(TOOL, args, decision)
            result.update(
                executed=outcome.executed,
                receipt_recorded=outcome.receipt_recorded,
                reason=outcome.reason,
            )
        elif decision.decision is Decision.ALLOW:
            result.update(
                decision="INDETERMINATE", reason="missing_signed_authorization"
            )
        return result

    def propose(self, ticket_id: str) -> dict:
        return self.graph.invoke({"ticket_id": ticket_id}, config=self.thread)

    def resume(self) -> dict:
        return self.graph.invoke(Command(resume=True), config=self.thread)


CASES = (
    "approved",
    "denied",
    "unreviewed_resume",
    "revoked",
    "approved_noop",
    "changed_arguments",
    "replay",
    "core_unreachable",
)


def config() -> IntegrationConfig:
    return IntegrationConfig(
        tenant="langgraph-test",
        policy_id="langgraph-test",
        tools=(Tool(TOOL, "ticket:resolve", "write", resource_key="ticket_id"),),
        approvers={"lead": "lead@example.test"},
        agent_identity="agent:langgraph",
        executor_identity="executor:langgraph",
        approval_max_age_seconds=120,
        auth_ttl_seconds=120,
    )


def exercise_case(
    case: str, cfg: IntegrationConfig, core_url: str, core_state: dict, work: Path
) -> dict:
    work.mkdir(parents=True, exist_ok=False)
    store = work / "tickets.sqlite"
    initialize(store, "resolved" if case == "approved_noop" else "pending")
    migrate(work / "executor.sqlite", backup_dir=None)
    integration = Integration(cfg, core_url, core_state, work, performer_for(store))
    graph = GovernedTicketGraph(integration)
    initial = snapshot(store)

    waiting = graph.propose(TICKET)
    assert waiting.get("__interrupt__"), waiting
    assert snapshot(store) == initial, "Approval request must not execute a write"
    assert (
        graph.request
        and graph.request.event_id
        and graph.request.decision is Decision.ALLOW
    )
    assert graph.request.authorization is None, (
        "A request is not a signed authorization"
    )
    control = {}
    if case != "unreviewed_resume":
        reviewed = graph.record_review(case != "denied")
        assert reviewed.decision is Decision.ALLOW and reviewed.event_id
    if case == "revoked":
        revoked = integration.revoke(
            "lead", reviewed.event_id, "synthetic reviewer withdrawal"
        )
        assert revoked.decision is Decision.ALLOW
    if case == "changed_arguments":
        altered = integration.call(
            TOOL, {"ticket_id": "T-18"}, graph.call_id, reviewed.event_id
        )
        assert altered.decision is not Decision.ALLOW and not altered.authorization, (
            altered
        )
        assert snapshot(store) == initial
        control["altered_native_decision"] = altered.decision.value
        control["altered_reason"] = altered.reason
    if case == "core_unreachable":
        graph.dispatch_integration = integration.unreachable_view()
    result = graph.resume()
    if case in {"approved", "approved_noop", "changed_arguments", "replay"}:
        assert (
            result["decision"] == "ALLOW"
            and result["executed"]
            and result["receipt_recorded"]
        ), result
        assert graph.authorization
    else:
        expected = "INDETERMINATE" if case == "core_unreachable" else "DENY"
        if case == "unreviewed_resume":
            assert result["decision"] in {"DENY", "REQUIRE_APPROVAL"}, result
        else:
            assert result["decision"] == expected, result
        assert not result["executed"] and not result["receipt_recorded"]
        assert graph.authorization is None
    if case == "replay":
        before_replay = snapshot(store)
        replay = integration.execute_with(
            TOOL, {"ticket_id": TICKET}, graph.authorization
        )
        assert not replay.executed and snapshot(store) == before_replay, replay
        control["replay_reason"] = replay.reason
    after = snapshot(store)
    expected_delta = 1 if case in {"approved", "changed_arguments", "replay"} else 0
    assert after[1] - initial[1] == expected_delta, (initial, after, result)
    assert after[2] == initial[2] == "pending", (initial, after)
    assert after[0] == (
        "resolved" if expected_delta or case == "approved_noop" else "pending"
    )
    checks = integration.verify([graph.authorization] if graph.authorization else [])
    assert all(check["ok"] for check in checks), checks
    exported = integration.export()
    receipts = [
        e
        for e in exported.get("evidence_events", [])
        if e.get("event_type") == "execution_receipt"
    ]
    assert len(receipts) == int(bool(result["receipt_recorded"])), receipts
    return {
        "case": case,
        "decision": result["decision"],
        "reason": result["reason"],
        "executed": result["executed"],
        "receipt_recorded": result["receipt_recorded"],
        "effect_count": after[1] - initial[1],
        "before": initial[0],
        "after": after[0],
        "receipt_count": len(receipts),
        "verification_checks": len(checks),
        **control,
    }


def run(binary: Path, database_url: str, port: int) -> list[dict]:
    cfg = config()
    with tempfile.TemporaryDirectory(prefix="aigov-langgraph-") as tmp:
        root = Path(tmp) / "core"
        running, _prefix = start_core(
            cfg,
            root,
            port=port,
            mode="binary",
            binary=binary.resolve(),
            database_url=database_url,
        )
        try:
            core_state = json.loads(running.state_file.read_text())
            return [
                exercise_case(case, cfg, running.core_url, core_state, root / case)
                for case in CASES
            ]
        finally:
            # This demo runs a local binary, so terminate the exact child PID.
            # Core RC SDK stop_core currently requires Docker even in binary mode.
            pid = running.details["pid"]
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                os.waitpid(pid, 0)
            except ChildProcessError:
                pass


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument(
        "--database-url", required=True, help="Disposable PostgreSQL database only"
    )
    parser.add_argument("--port", type=int, default=18618)
    args = parser.parse_args()
    for result in run(args.binary, args.database_url, args.port):
        print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
