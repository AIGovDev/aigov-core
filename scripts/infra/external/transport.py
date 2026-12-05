"""SSH transport restricted to an allowlist of commands used by the fault tests.

Only argv lists whose program is on ALLOWED_PROGRAMS are sent. Firewall and service commands are further
restricted to the disposable marker and unit prefix. Every command is recorded through the evidence sink.
"""
from __future__ import annotations

import shlex
import subprocess
from typing import Callable, Sequence

from guard import Config, GuardError, Host, SSH_PREFIX

ALLOWED_PROGRAMS = {"uname", "cat", "date", "sudo"}
FIREWALL_MARK = "aigov-test"


def check_argv(argv: Sequence[str]) -> None:
    if not argv:
        raise GuardError("empty command")
    if argv[0] not in ALLOWED_PROGRAMS:
        raise GuardError(f"program not allowed: {argv[0]!r}")
    if argv[0] == "sudo":
        if len(argv) < 2:
            raise GuardError("sudo without a command")
        inner = argv[1:]
        if inner[0] == "iptables":
            if "--comment" not in inner or inner[inner.index("--comment") + 1] != FIREWALL_MARK:
                raise GuardError("iptables rules must carry the aigov-test comment")
            if inner[1] not in ("-A", "-D"):
                raise GuardError("only iptables -A and -D are allowed")
        elif inner[:2] == ["systemctl", "stop"] or inner[:2] == ["systemctl", "start"]:
            unit = inner[2] if len(inner) > 2 else ""
            if not unit.startswith(SSH_PREFIX) or len(inner) != 3:
                raise GuardError("systemctl may only start or stop one aigov-test unit")
        else:
            raise GuardError(f"sudo command not allowed: {inner[0]!r}")


class SshTransport:
    def __init__(self, cfg: Config, sink: Callable[[dict], None] | None = None, timeout: float = 60.0):
        self.cfg = cfg
        self.sink = sink or (lambda record: None)
        self.timeout = timeout
        self.by_name = {h.name: h for h in cfg.hosts}

    def run(self, host_name: str, argv: Sequence[str]) -> subprocess.CompletedProcess:
        check_argv(argv)
        host: Host = self.by_name[host_name]
        remote = " ".join(shlex.quote(a) for a in argv)
        cmd = ["ssh", "-i", self.cfg.ssh_key, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
               "-o", "StrictHostKeyChecking=yes", f"{host.ssh_user}@{host.address}", remote]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout)
        self.sink({"host": host_name, "argv": list(argv), "exit": proc.returncode,
                   "stdout": proc.stdout[-2000:], "stderr": proc.stderr[-2000:]})
        return proc


class RecordingTransport:
    """Test double: records commands and returns scripted results. Used only for harness unit tests."""

    def __init__(self, cfg: Config, results: dict | None = None):
        self.cfg = cfg
        self.calls: list[tuple[str, list[str]]] = []
        self.results = results or {}

    def run(self, host_name: str, argv: Sequence[str]):
        check_argv(argv)
        self.calls.append((host_name, list(argv)))
        code, out = self.results.get(host_name, (0, ""))

        class _P:
            returncode = code
            stdout = out
            stderr = ""
        return _P()
