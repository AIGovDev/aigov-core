"""Infrastructure fencing: physically stopping a former primary, and confirming it, before authority transfer and promotion.

Application-level fencing (the etcd authority, the epoch, the fenced target) decides which node may issue. It does not stop a node that is
still running and still writes to its own database. Infrastructure fencing does that. It is a separate interface, because providers differ:
a bare-metal host, a VM, a managed database, and a container each have their own way to power off or isolate a node.

Contract, for any implementation:
- ``fence(node, deadline)`` asks the provider to stop the node. It returns a FenceConfirmation only after ``confirm`` has observed the stop.
- ``confirm(node)`` observes the stop independently of the command that requested it. It is the check the procedure relies on.
- Any failure, timeout, or unreachable control channel raises FencingUnconfirmed. The procedure then refuses to promote. Fencing is never assumed.

The reference implementation (LocalProcessFencer) stops a local PostgreSQL postmaster and confirms both that its process is gone and that its
port refuses connections. It is a reference for the contract, not a provider integration. A provider integration implements the same two methods.
"""

from __future__ import annotations

import os
import socket
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path


class FencingUnconfirmed(RuntimeError):
    """The node could not be shown to be stopped. The caller must not promote anything."""


@dataclass(frozen=True)
class FenceConfirmation:
    node: str
    method: str
    observed_pid: int | None
    port_refused: bool
    confirmed_at: float


class InfraFencer:
    """The provider-independent interface. Subclasses implement ``fence`` and ``confirm``."""

    def fence(self, node: str, deadline: float = 30.0) -> FenceConfirmation:  # pragma: no cover - interface
        raise NotImplementedError

    def confirm(self, node: str) -> FenceConfirmation:  # pragma: no cover - interface
        raise NotImplementedError


class LocalProcessFencer(InfraFencer):
    """Reference implementation for a PostgreSQL data directory on this host."""

    def __init__(self, pg_bin: Path, data_dir: Path, port: int) -> None:
        self.pg_bin = pg_bin
        self.data_dir = data_dir
        self.port = port

    def _live_pid(self) -> int | None:
        pidfile = self.data_dir / "postmaster.pid"
        if not pidfile.exists():
            return None
        try:
            pid = int(pidfile.read_text().splitlines()[0])
        except (ValueError, IndexError, OSError):
            return None
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return None
        except PermissionError:
            return pid
        return pid

    def _port_refused(self) -> bool:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(1.0)
            return s.connect_ex(("127.0.0.1", self.port)) != 0

    def confirm(self, node: str) -> FenceConfirmation:
        pid = self._live_pid()
        refused = self._port_refused()
        if pid is None and refused:
            return FenceConfirmation(node=node, method="local-process-stop", observed_pid=None, port_refused=True, confirmed_at=time.time())
        raise FencingUnconfirmed(f"{node}: still running (pid {pid}) or still accepting connections on port {self.port}")

    def fence(self, node: str, deadline: float = 30.0) -> FenceConfirmation:
        if self._live_pid() is not None:
            # Immediate shutdown: the postmaster and its backends are stopped without a clean checkpoint. A crash-like stop is the case to test.
            subprocess.run([str(self.pg_bin / "pg_ctl"), "stop", "-D", str(self.data_dir), "-m", "immediate", "-w"],
                           capture_output=True, timeout=max(5.0, deadline))
        end = time.time() + deadline
        last: Exception | None = None
        while time.time() < end:
            try:
                return self.confirm(node)
            except FencingUnconfirmed as exc:
                last = exc
                time.sleep(0.2)
        raise FencingUnconfirmed(f"fencing of {node} was not confirmed within {deadline} s: {last}")
