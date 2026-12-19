"""Offline SDK approval demo with an optional real local evidence ledger."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import tempfile
import uuid
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

from agents import Agent, RunConfig, Runner, function_tool
from agents.items import ModelResponse
from agents.models.interface import Model
from agents.usage import Usage
from openai.types.responses import (
    ResponseFunctionToolCall,
    ResponseOutputMessage,
    ResponseOutputText,
)

_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(_ROOT / "python"))
sys.path.insert(0, str(_ROOT / "examples/reference-runtime-common"))


class TicketScript(Model):
    """Emit one synthetic call and a fixed terminal response, without network."""

    def __init__(self) -> None:
        self.calls = 0

    async def get_response(self, *args, **kwargs) -> ModelResponse:
        self.calls += 1
        if self.calls == 1:
            item = ResponseFunctionToolCall(
                arguments='{"ticket_id":"T-17"}',
                call_id="ticket-demo-call",
                name="resolve_ticket",
                type="function_call",
            )
        elif self.calls == 2:
            item = ResponseOutputMessage(
                id="ticket-demo-message",
                role="assistant",
                status="completed",
                type="message",
                content=[
                    ResponseOutputText(type="output_text", text="Done.", annotations=[])
                ],
            )
        else:
            raise RuntimeError("unexpected additional model call")
        return ModelResponse(output=[item], usage=Usage(), response_id=None)

    async def stream_response(self, *args, **kwargs):
        raise NotImplementedError("the demo uses the non-streaming runner")


async def exercise(path: Path, case: str) -> dict:
    initial = "resolved" if case == "allowed_noop" else "pending"
    path.write_text(json.dumps({"ticket": "T-17", "status": initial, "revision": 0}))

    def observe() -> dict:
        return json.loads(path.read_text())

    entries = 0

    @function_tool(needs_approval=True)
    def resolve_ticket(ticket_id: str) -> str:
        """Resolve the synthetic ticket in the isolated local fixture."""
        nonlocal entries
        entries += 1
        state = observe()
        if state["ticket"] != ticket_id:
            raise ValueError("unexpected ticket")
        if state["status"] != "resolved":
            state.update(status="resolved", revision=state["revision"] + 1)
            path.write_text(json.dumps(state))
        return state["status"]

    agent = Agent(name="ticket-fixture", model=TicketScript(), tools=[resolve_ticket])
    config = RunConfig(tracing_disabled=True)
    before = observe()
    paused = await Runner.run(agent, "Resolve ticket T-17.", run_config=config)
    if len(paused.interruptions) != 1 or entries != 0 or observe() != before:
        raise RuntimeError("tool did not stop at one approval boundary")
    resumed = paused.to_state()
    approve = case != "denied"
    if approve:
        resumed.approve(paused.interruptions[0])
    else:
        resumed.reject(paused.interruptions[0])
    result = await Runner.run(agent, resumed, run_config=config)
    if result.interruptions:
        raise RuntimeError("unexpected second approval request")

    after = observe()
    expected = {
        "allowed": (1, 1, "resolved"),
        "denied": (0, 0, "pending"),
        "allowed_noop": (1, 0, "resolved"),
    }[case]
    effects = after["revision"] - before["revision"]
    if (entries, effects, after["status"]) != expected:
        raise RuntimeError(f"unexpected executor observations in {case}")
    return {
        "case": case,
        "approval": "allow" if approve else "deny",
        "effect_count": effects,
        "before": before["status"],
        "after": after["status"],
        "tool_entries": entries,
    }


def verify_evidence(observation: dict, base: str, api_key: str) -> None:
    """Persist only synthetic observations and independently read them back."""
    from aigov_py.runtime import EvidenceEvent, RuntimeGovernanceClient
    from flow import read_run

    target = urlsplit(base)
    if (
        target.scheme != "http"
        or target.hostname not in {"127.0.0.1", "::1", "localhost"}
        or target.path not in {"", "/"}
        or target.username
        or target.password
        or target.query
        or target.fragment
    ):
        raise ValueError("ledger must be a disposable local HTTP runtime")
    run_id = f"openai-agents-demo-{uuid.uuid4().hex}"
    event_id = f"{run_id}-observation"
    client = RuntimeGovernanceClient(base, api_key=api_key)
    # This is the outcome of a local fixture evaluation, not a purported tool output.
    payload = {
        "ai_system_id": "sdk-demo",
        "dataset_id": "scripted-ticket-fixture",
        "model_version_id": "scripted-1",
        "metric": "expected_effect_match",
        "value": 1.0,
        "threshold": 1.0,
        "passed": True,
        "observation": observation,
    }
    receipt = client.submit_evidence(
        EvidenceEvent(
            event_id=event_id,
            event_type="evaluation_reported",
            ts_utc=datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            actor="sdk-demo-observer",
            system="aigov-core-examples",
            run_id=run_id,
            payload=payload,
        )
    )
    _, export, verification = read_run(
        base=base, api_key=api_key, run_id=run_id, project=None, timeout=30
    )
    events = [
        event
        for event in export.get("evidence_events", [])
        if event["event_id"] == event_id
    ]
    chain = export.get("evidence_hashes", {}).get("log_chain", [])
    hashes = [
        record["record_hash"] for record in chain if record["event_id"] == event_id
    ]
    if (
        len(events) != 1
        or events[0]["payload"] != payload
        or hashes != [receipt.record_hash]
        or verification.get("ok") is not True
    ):
        raise RuntimeError("expected exact persisted observation and verified receipt")


async def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--verify-ledger", action="store_true", help="use a disposable local Core"
    )
    args = parser.parse_args()
    base = os.environ.get("AIGOV_AUDIT_BASE_URL", "http://127.0.0.1:8088")
    key = os.environ.get("AIGOV_API_KEY")
    if args.verify_ledger and not key:
        parser.error("--verify-ledger requires a disposable local AIGOV_API_KEY")
    with tempfile.TemporaryDirectory(prefix="aigov-ticket-demo-") as directory:
        for case in ("allowed", "denied", "allowed_noop"):
            observation = await exercise(Path(directory) / "ticket.json", case)
            if args.verify_ledger and key:
                verify_evidence(observation, base, key)
            print(json.dumps({**observation, "ledger_verified": args.verify_ledger}))


if __name__ == "__main__":
    asyncio.run(main())
