"""The agent's evidence records: a request, a read, a blocked call.

``AgentActor`` records what the agent asked for and what happened to it. It cannot approve, sign, or write a consequential event: an
approval is made by an approver through the gateway (``approval_flow.ApprovalChannel``), and an authorization is requested through
``approval_flow.Authorizer``. Calls that Core allows are performed by the executor (``executor.py``).
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .core import CoreClient, CoreDecision, new_event
from .tools import ToolSpec, args_binding_hash


def _spec(tools: Mapping[str, ToolSpec], tool: str) -> ToolSpec:
    spec = tools.get(tool)
    if spec is None:
        raise KeyError(
            f"tool {tool!r} is not registered; Core would refuse it, and no request is sent"
        )
    return spec


class AgentActor:
    """The agent's own identity, bound to one run."""

    def __init__(
        self, core: CoreClient, run_id: str, tools: Mapping[str, ToolSpec]
    ) -> None:
        self.core = core
        self.run_id = run_id
        self.tools = dict(tools)

    def _event(self, event_type: str, payload: dict[str, Any]):  # type: ignore[no-untyped-def]
        return new_event(
            event_type,
            self.run_id,
            payload,
            actor=self.core.actor,
            system=self.core.system,
        )

    def request_approval(
        self, tool: str, args: dict[str, Any], tool_call_id: str
    ) -> CoreDecision:
        spec = _spec(self.tools, tool)
        return self.core.submit(
            self._event(
                "tool_approval_requested",
                {
                    "tool_name": tool,
                    "tool_call_id": tool_call_id,
                    "args_binding_hash": args_binding_hash(spec, args),
                },
            )
        )

    def read(self, tool: str, args: dict[str, Any], tool_call_id: str) -> CoreDecision:
        spec = _spec(self.tools, tool)
        return self.core.submit(
            self._event(
                "tool_call",
                {
                    "tool_name": tool,
                    "tool_call_id": tool_call_id,
                    "args_binding_hash": args_binding_hash(spec, args),
                },
            )
        )

    def record_block(self, tool: str, tool_call_id: str, reason: str) -> CoreDecision:
        return self.core.submit(
            self._event(
                "tool_call_blocked",
                {"tool_name": tool, "tool_call_id": tool_call_id, "reason": reason},
            )
        )


# Approvals are not made here. An approver signs an approval and submits it through the gateway: see lifecycle.ApprovalChannel.
