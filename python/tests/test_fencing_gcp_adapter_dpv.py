"""GCP Compute Engine fencing adapter against a SIMULATED provider.

These tests run the adapter's logic against an in-process fake of the Compute Engine client. They show the adapter's failure semantics. They do
not show that the real provider behaves this way, and they do not validate any GCP resource. Real provider validation is a separate, approved step.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from aigov_py import infra_fencing as inf  # noqa: E402
from aigov_py.fencing_gcp import GcpComputeFencer, GcpInstance  # noqa: E402

TARGET = GcpInstance(project="simulated-project", zone="simulated-zone", instance="simulated-vm")


class SimulatedCompute:
    """Scripted provider: each status read returns the next scripted value; the last value repeats."""

    def __init__(self, statuses, stop_error: Exception | None = None, status_error: Exception | None = None) -> None:
        self.statuses = list(statuses)
        self.stop_error = stop_error
        self.status_error = status_error
        self.stops = 0

    def stop_instance(self, project, zone, instance):
        self.stops += 1
        if self.stop_error:
            raise self.stop_error

    def instance_status(self, project, zone, instance):
        if self.status_error:
            raise self.status_error
        value = self.statuses[0] if len(self.statuses) == 1 else self.statuses.pop(0)
        return value


def test_a_terminated_instance_is_confirmed_fenced():
    client = SimulatedCompute(["STOPPING", "TERMINATED"])
    fencer = GcpComputeFencer(client, TARGET, poll_interval=0.01)
    conf = fencer.fence("old", deadline=5)
    assert conf.method == "gcp-compute-instances-stop" and client.stops == 1


def test_a_rejected_stop_request_is_refused():
    client = SimulatedCompute(["RUNNING"], stop_error=RuntimeError("403 permission denied"))
    with pytest.raises(inf.FencingUnconfirmed, match="stop request failed"):
        GcpComputeFencer(client, TARGET, poll_interval=0.01).fence("old", deadline=2)


def test_an_unavailable_status_api_is_never_a_confirmation():
    client = SimulatedCompute(["TERMINATED"], status_error=TimeoutError("status API unreachable"))
    with pytest.raises(inf.FencingUnconfirmed, match="status unavailable"):
        GcpComputeFencer(client, TARGET, poll_interval=0.01).fence("old", deadline=1)


def test_an_instance_that_never_terminates_is_refused_at_the_deadline():
    client = SimulatedCompute(["STOPPING"])
    with pytest.raises(inf.FencingUnconfirmed, match="not confirmed within"):
        GcpComputeFencer(client, TARGET, poll_interval=0.01).fence("old", deadline=0.5)


def test_an_instance_that_is_started_again_after_being_seen_terminated_is_not_fenced():
    client = SimulatedCompute(["TERMINATED", "RUNNING"])
    fencer = GcpComputeFencer(client, TARGET, poll_interval=0.01)
    fencer.fence("old", deadline=5)  # confirmed once
    with pytest.raises(inf.FencingUnconfirmed, match="RUNNING"):
        fencer.confirm("old")  # the instance has since been restarted: a fresh confirmation is required and fails
