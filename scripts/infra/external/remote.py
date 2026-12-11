"""Remote execution abstraction for the external-host tests.

- Explicit identity: each host must present the machine-id that the operator recorded for it. A mismatch refuses.
- Separate machines: two hosts with the same machine-id are refused (they would share one kernel).
- Bounded execution: every command has a timeout and its output is truncated. A failing command raises.
- Target validation: a host or database that matches a production address or name is refused.
- Topology: at least core-a, core-b and etcd-c must be present, distinct and named.

Contract tests of this module use an injected runner. They prove the refusals and the bounds. They are not external acceptance.
"""
from __future__ import annotations

import subprocess
from dataclasses import dataclass
from typing import Callable, Sequence

from guard import Config, GuardError, Host
from transport import check_argv

REQUIRED_ROLES = ("core-a", "core-b", "etcd-c")
MAX_OUTPUT = 4000


class RemoteError(RuntimeError):
    pass


@dataclass(frozen=True)
class Result:
    host: str
    argv: tuple[str, ...]
    returncode: int
    stdout: str


Runner = Callable[[Host, Sequence[str], float], subprocess.CompletedProcess]


def ssh_runner(key: str) -> Runner:
    def run(host: Host, argv: Sequence[str], timeout: float):
        remote = " ".join(_quote(a) for a in argv)
        cmd = ["ssh", "-i", key, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
               "-o", "StrictHostKeyChecking=yes", f"{host.ssh_user}@{host.address}", remote]
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    return run


def _quote(a: str) -> str:
    import shlex
    return shlex.quote(a)


def validate_topology(cfg: Config, machine_ids: dict[str, str], production: set[str] | None = None) -> None:
    names = [h.name for h in cfg.hosts]
    for role in REQUIRED_ROLES:
        if role not in names:
            raise GuardError(f"incomplete topology: missing {role}")
    if len(set(names)) != len(names):
        raise GuardError("duplicate host names")
    seen: dict[str, str] = {}
    for h in cfg.hosts:
        mid = machine_ids.get(h.name, "")
        if not mid:
            raise GuardError(f"no machine-id recorded for {h.name}")
        if mid in seen:
            raise GuardError(f"{h.name} and {seen[mid]} report the same machine-id: not separate machines")
        seen[mid] = h.name
    for h in cfg.hosts:
        if production and (h.address in production or "prod" in h.name):
            raise GuardError(f"refusing production target {h.name} ({h.address})")
    if production:
        for url in cfg.core_urls:
            from urllib.parse import urlparse
            if (urlparse(url).hostname or "") in production:
                raise GuardError(f"refusing production Core URL {url}")
    if production and any(p in cfg.db_url for p in production):
        raise GuardError("refusing production database")


class RemoteExecutor:
    def __init__(self, cfg: Config, runner: Runner, expected_machine_ids: dict[str, str], timeout: float = 60.0,
                 on_result: Callable[[Result], None] | None = None):
        self.by_name = {h.name: h for h in cfg.hosts}
        self.runner = runner
        self.expected = expected_machine_ids
        self.timeout = timeout
        self.on_result = on_result or (lambda r: None)

    def run(self, host_name: str, argv: Sequence[str], timeout: float | None = None) -> Result:
        if host_name not in self.by_name:
            raise GuardError(f"unknown host {host_name!r}")
        check_argv(argv)
        host = self.by_name[host_name]
        try:
            proc = self.runner(host, list(argv), timeout or self.timeout)
        except subprocess.TimeoutExpired as exc:
            raise RemoteError(f"timeout after {exc.timeout}s on {host_name}: {argv[0]}") from exc
        out = (proc.stdout or "")[:MAX_OUTPUT]
        result = Result(host=host_name, argv=tuple(argv), returncode=proc.returncode, stdout=out)
        self.on_result(result)
        if proc.returncode != 0:
            raise RemoteError(f"command failed on {host_name} (exit {proc.returncode}): {argv[0]}")
        return result

    def verify_identity(self) -> dict[str, str]:
        """Read each host's machine-id and refuse any mismatch with the recorded expectation."""
        found: dict[str, str] = {}
        for name in self.by_name:
            mid = self.run(name, ["cat", "/etc/machine-id"]).stdout.strip()
            if not mid or len(mid) != 32:
                raise RemoteError(f"{name}: unreadable machine-id")
            if self.expected.get(name) != mid:
                raise GuardError(f"{name}: machine-id {mid} does not match the recorded identity")
            found[name] = mid
        return found
