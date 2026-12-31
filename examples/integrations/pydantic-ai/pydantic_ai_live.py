"""A native Pydantic AI deferred write with independent Core authorization.

No model-provider calls, no production data, no model access to reviewer keys.
"""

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
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4

from aigov_py.trusted import (
    Decision,
    Integration,
    IntegrationConfig,
    Tool,
    migrate,
    start_core,
)
from pydantic_ai import (
    Agent,
    DeferredToolRequests,
    DeferredToolResults,
    RunContext,
    ToolApproved,
)
from pydantic_ai.messages import ModelResponse, TextPart, ToolCallPart
from pydantic_ai.models.function import FunctionModel

TOOL = "resolve_ticket"
TICKET = "T-17"


@dataclass(frozen=True)
class ReviewBinding:
    core_call_id: str
    arguments: dict[str, str]
    approval_event_id: str


class GovernedTicket:
    """Host-owned single-run bindings; a framework approval is not a Core grant."""

    def __init__(self, integration: Integration):
        self.integration = integration
        self.bindings: dict[str, ReviewBinding] = {}
        self.authorizations: list[dict] = []
        self.attempts: list[dict] = []

    def bind_for_review(
        self, requests: DeferredToolRequests, approve: bool | None
    ) -> str:
        # Keep server-side history and validated args; never accept an event ID
        # supplied in tool arguments or a client-supplied approval record.
        if len(requests.approvals) != 1 or requests.calls:
            raise ValueError("this fixture accepts one deferred write only")
        call = requests.approvals[0]
        if call.tool_name != TOOL or call.tool_call_id in self.bindings:
            raise ValueError("unexpected or repeated deferred tool")
        args = dict(requests.validated_args[call.tool_call_id])
        if set(args) != {"ticket_id"} or not isinstance(args["ticket_id"], str):
            raise ValueError("unexpected validated arguments")
        core_call_id = str(uuid4())
        request = self.integration.request_approval(TOOL, args, core_call_id)
        if request.decision is not Decision.ALLOW or not request.event_id:
            raise RuntimeError(f"Core refused request: {request.decision.value}")
        event_id = ""
        if approve is not None:
            decision = self.integration.approve(
                "reviewer", request, TOOL, args, core_call_id, approve=approve
            )
            if decision.decision is not Decision.ALLOW or not decision.event_id:
                raise RuntimeError(f"Core refused review: {decision.decision.value}")
            event_id = decision.event_id
        self.bindings[call.tool_call_id] = ReviewBinding(core_call_id, args, event_id)
        return call.tool_call_id

    def execute(self, framework_call_id: str, ticket_id: str) -> dict:
        binding = self.bindings.get(framework_call_id)
        if binding is None:
            result = {
                "decision": "NOT_SUBMITTED",
                "reason": "unknown_framework_call",
                "executed": False,
                "receipt_recorded": False,
            }
        else:
            args = {"ticket_id": ticket_id}
            decision = self.integration.call(
                TOOL, args, binding.core_call_id, binding.approval_event_id
            )
            result = {
                "decision": decision.decision.value,
                "reason": decision.reason,
                "executed": False,
                "receipt_recorded": False,
            }
            if decision.decision is Decision.ALLOW and decision.authorization:
                self.authorizations.append(decision.authorization)
                outcome = self.integration.execute(TOOL, args, decision)
                result.update(
                    executed=outcome.executed,
                    receipt_recorded=outcome.receipt_recorded,
                    execution_reason=outcome.reason,
                )
            elif decision.decision is Decision.ALLOW:
                # An ALLOW event without a signed token cannot reach the executor.
                result["reason"] = "missing_signed_authorization"
        self.attempts.append(result)
        return result


def make_agent(host: GovernedTicket) -> Agent:
    def scripted(messages, info):
        if any(
            isinstance(part, ToolCallPart)
            for message in messages
            for part in message.parts
        ):
            return ModelResponse(
                parts=[TextPart("The requested action was processed.")]
            )
        return ModelResponse(
            parts=[
                ToolCallPart(TOOL, {"ticket_id": TICKET}, tool_call_id="fixture-call")
            ]
        )

    agent = Agent(FunctionModel(scripted), output_type=[str, DeferredToolRequests])

    @agent.tool(requires_approval=True)
    def resolve_ticket(ctx: RunContext[None], ticket_id: str) -> dict:
        """Resolve a synthetic ticket by its ID."""
        # ctx.tool_call_approved is framework state, not trusted authorization.
        return host.execute(ctx.tool_call_id or "", ticket_id)

    return agent


def run_case(config, running, state, work: Path, case: str) -> dict:
    work.mkdir()
    migrate(work / "executor.sqlite", backup_dir=None)
    db_path = work / "tickets.sqlite"
    with sqlite3.connect(db_path) as db:
        db.execute("CREATE TABLE tickets (id TEXT PRIMARY KEY, state TEXT NOT NULL)")
        db.execute("CREATE TABLE effects (id TEXT PRIMARY KEY)")
        db.execute(
            "INSERT INTO tickets VALUES (?, ?)",
            (TICKET, "resolved" if case == "approved_noop" else "pending"),
        )
        db.execute("INSERT INTO tickets VALUES ('T-99', 'pending')")

    def snapshot():
        # Separate SQLite connection and actual committed effects, not tool text.
        with sqlite3.connect(db_path) as db:
            return {
                "tickets": dict(
                    db.execute("SELECT id, state FROM tickets ORDER BY id")
                ),
                "effect_count": db.execute("SELECT count(*) FROM effects").fetchone()[
                    0
                ],
            }

    def perform(tool, args, execution_id):
        assert tool == TOOL
        with sqlite3.connect(db_path) as db:
            changed = db.execute(
                "UPDATE tickets SET state='resolved' WHERE id=? AND state='pending'",
                (args["ticket_id"],),
            ).rowcount
            if changed:
                db.execute("INSERT INTO effects VALUES (?)", (execution_id,))
        return {"success": True, "data": {"changed": bool(changed)}}

    integration = Integration(config, running.core_url, state, work, perform)
    host = GovernedTicket(integration)
    agent = make_agent(host)
    initial = snapshot()
    pending = agent.run_sync("Resolve synthetic ticket T-17.")
    assert isinstance(pending.output, DeferredToolRequests)
    assert snapshot() == initial and not host.attempts

    native_review = (
        None
        if case == "framework_approval_only"
        else case not in {"framework_denied", "core_rejected"}
    )
    fw_id = host.bind_for_review(pending.output, native_review)
    if case == "revoked":
        revoked = integration.revoke(
            "reviewer", host.bindings[fw_id].approval_event_id, "fixture revocation"
        )
        assert revoked.decision is Decision.ALLOW
    if case == "core_unreachable":
        host.integration = integration.unreachable_view()
    framework_result = case != "framework_denied"
    if case == "changed_args":
        framework_result = ToolApproved(override_args={"ticket_id": "T-99"})

    def resume():
        # This history is the host's original server-side Pydantic AI state.
        result = agent.run_sync(
            message_history=pending.all_messages(),
            deferred_tool_results=DeferredToolResults(
                approvals={fw_id: framework_result}
            ),
        )
        assert isinstance(result.output, str)

    resume()
    if case == "replay":
        resume()

    final = snapshot()
    export = integration.export()
    receipts = [
        event
        for event in export.get("evidence_events", [])
        if event.get("event_type") == "execution_receipt"
    ]
    checks = integration.verify(host.authorizations)
    assert all(check["ok"] for check in checks), checks
    effects = final["effect_count"] - initial["effect_count"]
    expected = 1 if case in {"approved", "replay"} else 0
    assert effects == expected, (case, host.attempts, initial, final)
    assert final["tickets"]["T-99"] == "pending"

    if case == "framework_denied":
        assert host.attempts == [] and not receipts
    elif case in {"approved", "approved_noop", "replay"}:
        assert host.attempts[0]["decision"] == "ALLOW"
        assert host.attempts[0]["executed"] and host.attempts[0]["receipt_recorded"]
        assert len(receipts) == 1
        if case == "replay":
            assert len(host.attempts) == 2 and not host.attempts[1]["executed"], (
                host.attempts
            )
    else:
        assert (
            len(host.attempts) == 1
            and not host.attempts[0]["executed"]
            and not receipts
        )
        if case == "core_unreachable":
            assert host.attempts[0]["decision"] == "INDETERMINATE", host.attempts
        elif case == "framework_approval_only":
            assert host.attempts[0]["decision"] in {"REQUIRE_APPROVAL", "DENY"}, (
                host.attempts
            )
        else:
            assert host.attempts[0]["decision"] == "DENY", host.attempts

    return {
        "case": case,
        "framework_approval": case != "framework_denied",
        "core_attempts": host.attempts,
        "receipt_count": len(receipts),
        "observed_effect_count": effects,
        "before": initial,
        "after": final,
        "verification_checks": len(checks),
    }


CASES = (
    "framework_denied",
    "approved",
    "approved_noop",
    "framework_approval_only",
    "core_rejected",
    "changed_args",
    "revoked",
    "core_unreachable",
    "replay",
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--database-url", required=True)
    parser.add_argument("--port", type=int, default=18688)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    config = IntegrationConfig(
        tenant="pydantic-ai-demo",
        policy_id="pydantic-ai-demo",
        tools=(Tool(TOOL, "ticket:resolve", "write", resource_key="ticket_id"),),
        approvers={"reviewer": "reviewer@example.test"},
        agent_identity="agent:pydantic",
        executor_identity="executor:pydantic",
    )
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "core"
        running, _prefix = start_core(
            config,
            root,
            port=args.port,
            mode="binary",
            binary=args.binary,
            database_url=args.database_url,
        )
        try:
            state = json.loads(running.state_file.read_text())
            rows = [
                run_case(config, running, state, Path(tmp) / case, case)
                for case in CASES
            ]
        finally:
            # This CLI launches a binary, not a Docker stack. The shared
            # stop_core helper checks Docker unconditionally even in binary
            # mode; terminate and reap only the process this launcher spawned.
            pid = running.details["pid"]
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            os.waitpid(pid, 0)
    result = {
        "scope": "native deferred tool flow, scripted FunctionModel, disposable Rust Core and SQLite, not production",
        "cases": rows,
    }
    encoded = json.dumps(result, indent=2, sort_keys=True)
    print(encoded)
    if args.output:
        args.output.write_text(encoded + "\n")


if __name__ == "__main__":
    main()
