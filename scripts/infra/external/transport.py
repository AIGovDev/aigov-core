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
        elif inner[:2] == ["-u", "postgres"]:
            check_postgres_argv(inner[2:])
        else:
            raise GuardError(f"sudo command not allowed: {inner[0]!r}")


PG_BIN_PREFIX = "/usr/lib/postgresql/16/bin/"
DATA_PREFIX = "/var/lib/aigov-test/"


def _under(path: str, prefix: str) -> bool:
    return path.startswith(prefix) and ".." not in path.split("/") and not any(c in path for c in " ;|&$`")


def check_postgres_argv(argv: Sequence[str]) -> None:
    """Only the three PostgreSQL operations the fault tests need, and only on disposable data directories."""
    if not argv:
        raise GuardError("empty postgres command")
    if argv[0] == PG_BIN_PREFIX + "pg_ctl":
        if len(argv) != 5 or argv[1] != "promote" or argv[2] != "-D" or argv[4] != "-w":
            raise GuardError("pg_ctl is allowed only as: pg_ctl promote -D <dir> -w")
        if not _under(argv[3], DATA_PREFIX):
            raise GuardError("data directory must be under the aigov-test prefix")
        return
    if argv[0] == PG_BIN_PREFIX + "pg_rewind":
        if len(argv) != 5 or argv[1] != "--target-pgdata" or argv[3] != "--source-server":
            raise GuardError("pg_rewind is allowed only with --target-pgdata and --source-server")
        if not _under(argv[2], DATA_PREFIX) or "host=" not in argv[4] or "port=" not in argv[4]:
            raise GuardError("pg_rewind target and source must be explicit")
        return
    if argv[0] == "touch":
        if len(argv) != 2 or not argv[1].endswith("/standby.signal") or not _under(argv[1], DATA_PREFIX):
            raise GuardError("touch is allowed only for standby.signal under the aigov-test prefix")
        return
    raise GuardError(f"postgres command not allowed: {argv[0]!r}")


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
