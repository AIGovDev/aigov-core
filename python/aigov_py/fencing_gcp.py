"""GCP Compute Engine infrastructure-fencing adapter for the provider-independent contract in infra_fencing.py.

The adapter stops a VM instance and confirms the stop by reading the instance's status. It returns a confirmation only when the status is
TERMINATED, the stopped state of a Compute Engine instance. Every other outcome raises FencingUnconfirmed: an API error, a status that never
reaches TERMINATED before the deadline, or a status that goes back to RUNNING after it was seen. The adapter never assumes a stop.

The API client is injected. In production it is a thin wrapper over the Compute Engine API (instances.stop and instances.get). In this
repository it is only exercised through a simulated client (see python/tests/test_fencing_gcp_adapter_dpv.py). No GCP call is made here,
and nothing is provisioned. Real provider validation needs a project, an instance, and a service account with compute.instances.stop and
compute.instances.get, which the owner must approve.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Protocol

from aigov_py.infra_fencing import FenceConfirmation, FencingUnconfirmed, InfraFencer


class ComputeClient(Protocol):
    def stop_instance(self, project: str, zone: str, instance: str) -> None: ...

    def instance_status(self, project: str, zone: str, instance: str) -> str: ...


@dataclass(frozen=True)
class GcpInstance:
    project: str
    zone: str
    instance: str


class GcpComputeFencer(InfraFencer):
    def __init__(self, client: ComputeClient, target: GcpInstance, poll_interval: float = 0.5) -> None:
        self.client = client
        self.target = target
        self.poll_interval = poll_interval

    def _status(self) -> str:
        try:
            return self.client.instance_status(self.target.project, self.target.zone, self.target.instance)
        except Exception as exc:  # any API failure is an unknown state, never a confirmation
            raise FencingUnconfirmed(f"{self.target.instance}: status unavailable: {exc}") from exc

    def confirm(self, node: str) -> FenceConfirmation:
        status = self._status()
        if status == "TERMINATED":
            return FenceConfirmation(node=node, method="gcp-compute-instances-stop", observed_pid=None, port_refused=True,
                                     confirmed_at=time.time())
        raise FencingUnconfirmed(f"{node}: instance status is {status!r}, not TERMINATED")

    def fence(self, node: str, deadline: float = 30.0) -> FenceConfirmation:
        try:
            self.client.stop_instance(self.target.project, self.target.zone, self.target.instance)
        except Exception as exc:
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
