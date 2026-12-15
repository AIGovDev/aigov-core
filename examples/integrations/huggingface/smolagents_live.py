"""Run against release Core and PostgreSQL; no model API or remote code."""

import argparse
import json
import tempfile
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


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--database-url", required=True)
    parser.add_argument(
        "--output-dir",
        type=Path,
        help="Write the synthetic audit export and verified execution trace here.",
    )
    args = parser.parse_args()
    config = IntegrationConfig(
        tenant="smolagents-test",
        policy_id="smolagents-test",
        tools=(
            Tool("read_order", "order:read", "read", resource_key="order_id"),
            Tool("refund_order", "order:refund", "write", resource_key="order_id"),
        ),
        approvers={"lead": "lead@example.test"},
        agent_identity="agent:smol",
        executor_identity="executor:smol",
    )
    performed = []

    def perform(tool, arguments, execution_id):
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
            from aigov_py.trusted import Decision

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
                print(f"Demo evidence written to {args.output_dir}.")
        finally:
            stop_core(root, prefix)


if __name__ == "__main__":
    main()
