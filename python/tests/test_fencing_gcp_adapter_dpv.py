"""GCP Compute Engine fencing adapter against a SIMULATED provider (F11).

These tests run the adapter's logic against an in-process fake of the Compute Engine client. They show the adapter's failure semantics,
and they show nothing about real GCP behavior. No GCP resource is touched. Real provider validation is a separate, approved step.

Each scenario asserts that fencing is refused (FencingUnconfirmed) unless the provider has actually reported TERMINATED for the configured
instance id. The positive control is the only scenario that confirms.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from aigov_py import infra_fencing as inf  # noqa: E402
from aigov_py.fencing_gcp import GcpComputeFencer, GcpInstance  # noqa: E402

TARGET = GcpInstance(project="simulated-project", zone="simulated-zone", instance="simulated-vm", instance_id="1000000000001")


class Forbidden(Exception):
    """A simulated HTTP 403 from the provider."""


class SimulatedCompute:
    """Scripted provider. ``states`` is a list of (instance id, status) observations; the last one repeats. An exception instance in
    ``states`` is raised instead of returned. ``stop_error`` is raised by the stop request, if set."""

    def __init__(self, states, stop_error: Exception | None = None) -> None:
        self.states = list(states)
        self.stop_error = stop_error
        self.stops = 0
        self.reads = 0

    def stop_instance(self, project, zone, instance):
        self.stops += 1
        if self.stop_error is not None:
            raise self.stop_error

    def instance_state(self, project, zone, instance):
        self.reads += 1
        item = self.states[0] if len(self.states) == 1 else self.states.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def _fencer(client, poll: float = 0.01) -> GcpComputeFencer:
    return GcpComputeFencer(client, TARGET, poll_interval=poll)


ID = TARGET.instance_id


def test_a_terminated_instance_with_the_configured_id_is_confirmed(self=None):
    """Positive control."""
    client = SimulatedCompute([(ID, "STOPPING"), (ID, "TERMINATED")])
    conf = _fencer(client).fence("old", deadline=5)
    assert conf.method == "gcp-compute-instances-stop" and client.stops == 1


def test_a_permission_denied_stop_request_is_refused_and_nothing_is_polled(self=None):
    client = SimulatedCompute([(ID, "RUNNING")], stop_error=Forbidden("403 compute.instances.stop denied"))
    with pytest.raises(inf.FencingUnconfirmed, match="stop request failed"):
        _fencer(client).fence("old", deadline=2)
    assert client.reads == 0


def test_an_api_timeout_on_the_status_read_is_never_a_confirmation(self=None):
    client = SimulatedCompute([(ID, "TERMINATED"), TimeoutError("status API unreachable")])
    fencer = _fencer(client)
    fencer.confirm("old")  # the first read observed TERMINATED
    with pytest.raises(inf.FencingUnconfirmed, match="status unavailable"):
        fencer.confirm("old")  # a later read times out: the earlier observation is not reused


def test_a_status_read_denied_by_permission_is_refused(self=None):
    client = SimulatedCompute([Forbidden("403 compute.instances.get denied")])
    with pytest.raises(inf.FencingUnconfirmed, match="status unavailable"):
        _fencer(client).fence("old", deadline=1)


def test_a_delayed_shutdown_within_the_deadline_is_confirmed_once_terminated(self=None):
    client = SimulatedCompute([(ID, "STOPPING"), (ID, "STOPPING"), (ID, "TERMINATED")])
    assert _fencer(client).fence("old", deadline=5).method == "gcp-compute-instances-stop"


def test_a_delayed_shutdown_beyond_the_deadline_is_refused(self=None):
    client = SimulatedCompute([(ID, "STOPPING")])
    with pytest.raises(inf.FencingUnconfirmed, match="not confirmed within"):
        _fencer(client).fence("old", deadline=0.3)


def test_an_unsuccessful_fencing_that_stays_running_is_refused(self=None):
    client = SimulatedCompute([(ID, "RUNNING")])
    with pytest.raises(inf.FencingUnconfirmed, match="not confirmed within"):
        _fencer(client).fence("old", deadline=0.3)


def test_a_recreated_instance_with_the_same_name_but_another_id_is_refused(self=None):
    """The name matches, the VM is stopped, and the id is not the configured one: this is a different machine."""
    client = SimulatedCompute([("2000000000009", "TERMINATED")])
    with pytest.raises(inf.FencingUnconfirmed, match="not the configured"):
        _fencer(client).fence("old", deadline=2)


def test_an_unexpected_restart_after_a_confirmation_is_refused_on_the_next_check(self=None):
    client = SimulatedCompute([(ID, "TERMINATED"), (ID, "RUNNING")])
    fencer = _fencer(client)
    fencer.fence("old", deadline=5)  # confirmed once
    with pytest.raises(inf.FencingUnconfirmed, match="RUNNING"):
        fencer.confirm("old")  # the instance has since been started again: a fresh confirmation fails


@pytest.mark.parametrize("status", ["SUSPENDED", "SUSPENDING", "terminated", "TERMINATED ", "", "UNKNOWN_FUTURE_STATE"])
def test_an_ambiguous_or_non_terminal_status_is_never_a_confirmation(status, self=None):
    client = SimulatedCompute([(ID, status)])
    with pytest.raises(inf.FencingUnconfirmed):
        _fencer(client).confirm("old")


def test_a_stop_that_times_out_is_refused_even_if_the_instance_later_shows_terminated(self=None):
    """The stop request's outcome is unknown after a timeout. The adapter refuses, which is conservative: it does not infer the stop
    from a later read. A re-run of fencing, with a successful request, is the operator's recovery."""
    client = SimulatedCompute([(ID, "TERMINATED")], stop_error=TimeoutError("stop request timed out"))
    with pytest.raises(inf.FencingUnconfirmed, match="stop request failed"):
        _fencer(client).fence("old", deadline=2)
