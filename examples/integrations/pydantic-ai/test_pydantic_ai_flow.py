"""SDK-only and unreachable-runtime checks. Not positive Core execution tests."""

import pytest
from pydantic_ai import ToolApproved
from pydantic_ai_flow_helpers import HostFixture


@pytest.fixture
def fixture(tmp_path):
    return HostFixture(tmp_path)


def test_native_pydantic_pause_and_reject(fixture):
    pending = fixture.pause()
    assert pending.output.validated_args["fixture-call"] == {"ticket_id": "T-17"}
    fixture.resume(pending, False)
    assert fixture.host.attempts == []
    assert fixture.effects == []


def test_native_approval_without_host_binding_cannot_execute(fixture):
    pending = fixture.pause()
    fixture.resume(pending, True)
    assert fixture.host.attempts == [
        {
            "decision": "NOT_SUBMITTED",
            "reason": "unknown_framework_call",
            "executed": False,
            "receipt_recorded": False,
        }
    ]
    assert fixture.effects == []


def test_native_approval_override_without_binding_cannot_execute(fixture):
    pending = fixture.pause()
    fixture.resume(pending, ToolApproved(override_args={"ticket_id": "T-99"}))
    assert fixture.host.attempts[0]["decision"] == "NOT_SUBMITTED"
    assert not fixture.host.attempts[0]["executed"]
    assert fixture.effects == []


def test_actual_unreachable_core_refuses_binding(fixture):
    pending = fixture.pause()
    with pytest.raises(RuntimeError, match="Core refused request: INDETERMINATE"):
        fixture.host.bind_for_review(pending.output, True)
    assert fixture.host.bindings == {}
    fixture.resume(pending, True)
    assert not fixture.host.attempts[0]["executed"]
    assert fixture.effects == []
