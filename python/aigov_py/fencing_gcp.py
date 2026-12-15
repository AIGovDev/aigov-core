"""GCP Compute Engine infrastructure-fencing adapter for the provider-independent contract in infra_fencing.py.

The adapter stops a VM and confirms the stop by reading the instance's status. It confirms only when all of these hold:
  - the instance's provider-assigned ID is the one that was configured (a VM recreated under the same name has a new ID, and is refused);
  - the status is exactly ``TERMINATED``, the stopped state of a Compute Engine instance. Every other status is refused, including
    ``SUSPENDED`` (memory is kept, processes are not stopped) and any value the adapter does not recognise.
Every other outcome raises FencingUnconfirmed: a permission denial, an API timeout, a stop that is never observed before the deadline, or
a status that returns to ``RUNNING`` after it was observed. The adapter never assumes a stop.

The API client is injected. In production it wraps the Compute Engine API (``instances.stop`` and ``instances.get``). In this repository it
is exercised only through a simulated client (python/tests/test_fencing_gcp_adapter_dpv.py). No GCP call is made here and nothing is
provisioned. Real provider validation needs a project, an instance, and a service account with compute.instances.stop and
compute.instances.get, which the owner must approve.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Protocol

from aigov_py.infra_fencing import FenceConfirmation, FencingUnconfirmed, InfraFencer

# The Compute Engine instance status values. Only TERMINATED confirms a stop.
KNOWN_STATUSES = frozenset({
    "PROVISIONING", "STAGING", "RUNNING", "STOPPING", "SUSPENDING", "SUSPENDED", "REPAIRING", "TERMINATED",
})
CONFIRMED_STATUS = "TERMINATED"


class ComputeClient(Protocol):
    def stop_instance(self, project: str, zone: str, instance: str) -> None: ...

    def instance_state(self, project: str, zone: str, instance: str) -> tuple[str, str]:
        """Return (provider instance id, status). Raise on any API failure."""
        ...


@dataclass(frozen=True)
class GcpInstance:
    project: str
    zone: str
    instance: str
    instance_id: str  # the provider-assigned numeric id, not the name: a recreated VM has a new id


class GcpComputeFencer(InfraFencer):
    def __init__(self, client: ComputeClient, target: GcpInstance, poll_interval: float = 0.5) -> None:
        self.client = client
        self.target = target
        self.poll_interval = poll_interval

    def _state(self) -> tuple[str, str]:
        try:
            return self.client.instance_state(self.target.project, self.target.zone, self.target.instance)
        except Exception as exc:  # any API failure is an unknown state, never a confirmation
            raise FencingUnconfirmed(f"{self.target.instance}: status unavailable: {exc}") from exc

    def confirm(self, node: str) -> FenceConfirmation:
        instance_id, status = self._state()
        if instance_id != self.target.instance_id:
            raise FencingUnconfirmed(
                f"{node}: instance {self.target.instance} now has id {instance_id!r}, not the configured {self.target.instance_id!r}"
            )
        if status == CONFIRMED_STATUS:
            return FenceConfirmation(node=node, method="gcp-compute-instances-stop", observed_pid=None, port_refused=True,
                                     confirmed_at=time.time())
        if status not in KNOWN_STATUSES:
            raise FencingUnconfirmed(f"{node}: unrecognised instance status {status!r}")
        raise FencingUnconfirmed(f"{node}: instance status is {status!r}, not {CONFIRMED_STATUS}")

    def fence(self, node: str, deadline: float = 30.0) -> FenceConfirmation:
        try:
            self.client.stop_instance(self.target.project, self.target.zone, self.target.instance)
        except Exception as exc:  # a permission denial or a timeout on the stop request: nothing was requested, so nothing is fenced
            raise FencingUnconfirmed(f"{node}: stop request failed: {exc}") from exc
        end = time.time() + deadline
        last: Exception | None = None
        while time.time() < end:
            try:
                return self.confirm(node)
            except FencingUnconfirmed as exc:
                last = exc
                time.sleep(self.poll_interval)
        raise FencingUnconfirmed(f"fencing of {node} was not confirmed within {deadline} s: {last}")
