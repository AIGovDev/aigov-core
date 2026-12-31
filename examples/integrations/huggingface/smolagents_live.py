"""Run against release Core and PostgreSQL; no model API or remote code."""

# UNAVAILABLE under the hybrid authorization contract. This example uses the retired approval, authorization or key path.
# It stops before doing anything. Status and the migration plan: examples/HYBRID_CONTRACT_STATUS.md.
raise ImportError("unavailable under the hybrid authorization contract: see examples/HYBRID_CONTRACT_STATUS.md")

import argparse
import json
import shutil
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path

from smolagents import ToolCallingAgent
from smolagents.models import (
    ChatMessage,
    ChatMessageToolCall,
    ChatMessageToolCallFunction,
    MessageRole,
    Model,
)

from aigov_py.runtime.adapters.smolagents import (
    invoke_registered_tool,
    make_smolagents_tool,
    take_pending_approval,
)
from aigov_py.trusted import (
    Decision,
    Integration,
    IntegrationConfig,
    Tool,
    migrate,
    start_core,
    stop_core,
)


class ScriptedModel(Model):
    """Local deterministic model stub; it makes no API calls or model downloads."""

    def __init__(self, plan):
        super().__init__(model_id="aigov-smolagents-integration-test")
        self.plan = list(plan)
        self.inputs = []

    def generate(
        self,
        messages,
        stop_sequences=None,
        response_format=None,
        tools_to_call_from=None,
        **kwargs,
    ):
        self.inputs.extend(str(message) for message in messages)
        name, arguments = self.plan.pop(0)
        call = ChatMessageToolCall(
            id=f"test-call-{len(self.plan)}",
            type="function",
            function=ChatMessageToolCallFunction(name=name, arguments=arguments),
        )
        return ChatMessage(
            role=MessageRole.ASSISTANT,
            content="",
            tool_calls=[call],
        )


def run_agent(tools, plan, task):
    model = ScriptedModel(plan)
    agent = ToolCallingAgent(
        tools=tools,
        model=model,
        max_steps=len(plan) + 1,
        verbosity_level=0,
    )
    return agent.run(task), model


def apply_ticket_effect(work, arguments, execution_id):
    # The independent oracle reads this store alone, never the adapter verdict.
    with sqlite3.connect(work / "tickets.sqlite") as db:
        changed = db.execute(
            "UPDATE ticket SET state = 'resolved' WHERE id = ? AND state = 'pending'",
            (arguments["ticket_id"],),
        ).rowcount
        if changed:
            db.execute("INSERT INTO effects VALUES (?)", (execution_id,))
    return {"success": True, "data": {"changed": bool(changed)}}


def backup_ticket_store(store, destination):
    # Copy committed database state, not the live file or SQLite sidecars.
    with (
        closing(sqlite3.connect(store)) as source,
        closing(sqlite3.connect(destination)) as target,
    ):
        source.backup(target)


def exercise_ticket_controls(integration, work, checkpoint_dir=None):
    """Compare reviewer decisions with independent reads of a synthetic ticket store."""
    store = work / "tickets.sqlite"
    with sqlite3.connect(store) as db:
        db.execute("CREATE TABLE ticket (id TEXT PRIMARY KEY, state TEXT NOT NULL)")
        db.execute("CREATE TABLE effects (id TEXT PRIMARY KEY)")
        db.execute("INSERT INTO ticket VALUES ('T-17', 'pending')")

    def snapshot():
        with sqlite3.connect(store) as db:
            state = db.execute("SELECT state FROM ticket WHERE id = 'T-17'").fetchone()[
                0
            ]
            count = db.execute("SELECT count(*) FROM effects").fetchone()[0]
        return state, count

    tool = make_smolagents_tool(
        integration.agent,
        integration.executor,
        "resolve_ticket",
        description="Resolve a local synthetic support ticket",
        inputs={"ticket_id": {"type": "string", "description": "Ticket identifier"}},
    )
    if checkpoint_dir is not None:
        checkpoint_dir.mkdir()
        backup_ticket_store(store, checkpoint_dir / "00-initial.sqlite")

    cases = []
    for case, approved, expectation in (
        ("denied", False, ("pending", 0)),
        ("approved", True, ("resolved", 1)),
        ("approved_noop", True, ("resolved", 0)),
    ):
        before, count = snapshot()
        result, _ = run_agent(
            [tool],
            [
                ("resolve_ticket", {"ticket_id": "T-17"}),
                ("final_answer", {"answer": "request submitted"}),
            ],
            "Request resolution for ticket T-17",
        )
        assert result == "request submitted"
        handle = take_pending_approval(tool)
        assert handle.arguments == {"ticket_id": "T-17"}
        assert snapshot() == (before, count), "Proposal must not change the ticket"
        review = integration.approve(
            "lead",
            handle.request,
            handle.tool,
            handle.arguments,
            handle.call_id,
            approve=approved,
        )
        assert review.decision is Decision.ALLOW and review.event_id
        outcome = invoke_registered_tool(
            integration.agent,
            integration.executor,
            handle.tool,
            handle.arguments,
            call_id=handle.call_id,
            approval_event_id=review.event_id,
        )
        assert outcome["decision"] == ("ALLOW" if approved else "DENY"), outcome
        assert outcome["executed"] is approved, outcome
        if approved:
            assert outcome["receipt_recorded"], outcome
        after, final_count = snapshot()
        observed = {
            "case": case,
            "approval": "approved" if approved else "denied",
            "effect_count": final_count - count,
            "before": before,
            "after": after,
        }
        assert (after, observed["effect_count"]) == expectation, observed
        cases.append(observed)
        if checkpoint_dir is not None:
            backup_ticket_store(
                store, checkpoint_dir / f"{len(cases):02d}-{case}.sqlite"
            )
        print(json.dumps(observed, sort_keys=True))
    return cases


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--database-url", required=True)
    parser.add_argument(
        "--output-dir",
        type=Path,
        help="Write the synthetic audit export and verified execution trace here.",
    )
    parser.add_argument(
        "--keep-evidence",
        action="store_true",
        help="Keep four synthetic SQLite checkpoints under OUTPUT_DIR/ticket-evidence.",
    )
    args = parser.parse_args()
    evidence_dir = None
    if args.keep_evidence:
        if args.output_dir is None:
            parser.error("--keep-evidence requires --output-dir")
        evidence_dir = args.output_dir / "ticket-evidence"
        if evidence_dir.exists() or evidence_dir.is_symlink():
            parser.error(f"{evidence_dir} already exists; choose a fresh --output-dir")
    config = IntegrationConfig(
        tenant="smolagents-test",
        policy_id="smolagents-test",
        tools=(
            Tool("read_order", "order:read", "read", resource_key="order_id"),
            Tool("refund_order", "order:refund", "write", resource_key="order_id"),
            Tool("resolve_ticket", "ticket:resolve", "write", resource_key="ticket_id"),
        ),
        approvers={"lead": "lead@example.test"},
        agent_identity="agent:smol",
        executor_identity="executor:smol",
    )
    performed = []

    def perform(tool, arguments, execution_id):
        if tool == "resolve_ticket":
            return apply_ticket_effect(work, arguments, execution_id)
        performed.append((tool, arguments))
        return {"success": True, "data": {"ok": True}}

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "core"
        running, prefix = start_core(
            config,
            root,
            port=18588,
            mode="binary",
            binary=args.binary,
            database_url=args.database_url,
        )
        try:
            state = json.loads(running.state_file.read_text())
            work = root / "run"
            work.mkdir(exist_ok=True)
            migrate(work / "executor.sqlite", backup_dir=None)
            integration = Integration(config, running.core_url, state, work, perform)
            # Capture issued authorizations in host-owned demo state only. The
            # adapter never places these values in model-controlled arguments.
            signed_authorizations = []
            original_read = integration.agent.read
            original_submit_write = integration.agent.submit_write

            def capture_read_authorization(tool, arguments, call_id):
                decision = original_read(tool, arguments, call_id)
                if decision.authorization:
                    signed_authorizations.append(decision.authorization)
                return decision

            def capture_authorization(tool, arguments, call_id, approval_event_id):
                decision = original_submit_write(
                    tool, arguments, call_id, approval_event_id
                )
                if decision.authorization:
                    signed_authorizations.append(decision.authorization)
                return decision

            integration.agent.read = capture_read_authorization
            integration.agent.submit_write = capture_authorization
            inputs = {"order_id": {"type": "string", "description": "Order identifier"}}
            read = make_smolagents_tool(
                integration.agent,
                integration.executor,
                "read_order",
                description="Read order",
                inputs=inputs,
            )
            write = make_smolagents_tool(
                integration.agent,
                integration.executor,
                "refund_order",
                description="Refund order",
                inputs=inputs,
            )
            read_result, _ = run_agent(
                [read, write],
                [
                    ("read_order", {"order_id": "one"}),
                    ("final_answer", {"answer": "read checked"}),
                ],
                "Read order one",
            )
            assert read_result == "read checked"
            assert len(performed) == 1
            print("Agent read proposal: Core ALLOW; registered read executed.")

            write_result, write_model = run_agent(
                [read, write],
                [
                    ("refund_order", {"order_id": "one"}),
                    ("final_answer", {"answer": "approval required"}),
                ],
                "Refund order one",
            )
            assert write_result == "approval required"

            # Consume the original agent request, arguments, and call ID from
            # host-only state; do not create a second request or expose IDs to the model.
            handle = take_pending_approval(write)
            cid = handle.call_id
            original = handle.arguments
            request = handle.request
            assert request.event_id not in "\n".join(write_model.inputs)
            assert "request_event_id" not in "\n".join(write_model.inputs)
            assert "call_id" not in "\n".join(write_model.inputs)
            assert len(performed) == 1
            assert request.event_id
            print("Agent write proposal: approval required; no side effect executed.")
            approval = integration.approve(
                "lead", request, "refund_order", original, cid
            )
            assert approval.decision is Decision.ALLOW and approval.event_id
            changed = invoke_registered_tool(
                integration.agent,
                integration.executor,
                "refund_order",
                {"order_id": "two"},
                call_id=cid,
                approval_event_id=approval.event_id,
            )
            assert not changed["executed"]
            print(f"Modified arguments: {changed['decision']}; execution refused.")
            allowed = invoke_registered_tool(
                integration.agent,
                integration.executor,
                "refund_order",
                original,
                call_id=cid,
                approval_event_id=approval.event_id,
            )
            assert allowed["executed"] and allowed["receipt_recorded"]
            assert len(signed_authorizations) == 2
            print("Exact approved arguments: ALLOW; execution receipt recorded.")
            replay = invoke_registered_tool(
                integration.agent,
                integration.executor,
                "refund_order",
                original,
                call_id=cid,
                approval_event_id=approval.event_id,
            )
            assert not replay["executed"]
            assert len(performed) == 2
            print(f"Replay: {replay['decision']}; second execution refused.")

            checkpoint_dir = work / "ticket-evidence" if evidence_dir else None
            ticket_controls = exercise_ticket_controls(
                integration, work, checkpoint_dir
            )
            verification = integration.verify(signed_authorizations)
            assert all(check["ok"] for check in verification), verification
            exported = integration.export()
            assert exported.get("evidence_hashes", {}).get("log_chain")
            print("Core chain and offline authorization checks: PASS.")

            if args.output_dir:
                args.output_dir.mkdir(parents=True, exist_ok=True)
                trace = {
                    "schema_version": "aigov.smolagents.demo.v1",
                    "model": "deterministic local ScriptedModel; no LLM inference",
                    "run_id": integration.run_id,
                    "authorization_bundle": {
                        "public_key": state["authorization_public_key"],
                        "audience": config.executor_identity,
                        "authorizations": signed_authorizations,
                    },
                    "steps": [
                        {
                            "name": "registered_read",
                            "decision": "ALLOW",
                            "executed": True,
                        },
                        {
                            "name": "write_proposal",
                            "decision": "REQUIRE_APPROVAL",
                            "executed": False,
                        },
                        {
                            "name": "modified_arguments",
                            "decision": changed["decision"],
                            "executed": False,
                        },
                        {
                            "name": "approved_exact_arguments",
                            "decision": allowed["decision"],
                            "executed": allowed["executed"],
                            "receipt_recorded": allowed["receipt_recorded"],
                        },
                        {
                            "name": "replay",
                            "decision": replay["decision"],
                            "executed": replay["executed"],
                        },
                    ],
                    "ticket_controls": ticket_controls,
                    "verification": verification,
                    "trust_assumptions": [
                        "The Core authorization public key is provisioned to the executor by the local test harness.",
                        "Only registered wrapper calls are governed; unwrapped shell or Python tools can bypass this adapter.",
                        "The performer is an in-process synthetic callback, not an external business system.",
                        "The model is deterministic test code, not a live LLM.",
                    ],
                }
                (args.output_dir / "execution-trace.json").write_text(
                    json.dumps(trace, indent=2) + "\n", encoding="utf-8"
                )
                (args.output_dir / "audit-export.json").write_text(
                    json.dumps(exported, indent=2) + "\n", encoding="utf-8"
                )
                if checkpoint_dir is not None:
                    shutil.copytree(checkpoint_dir, evidence_dir)
                print(f"Demo evidence written to {args.output_dir}.")
        finally:
            stop_core(root, prefix)


if __name__ == "__main__":
    main()
