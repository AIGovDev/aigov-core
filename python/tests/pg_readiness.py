"""Bounded, observable start of a PostgreSQL server for the test suites (T02).

A server is ready when it accepts a connection (pg_isready), not when pg_ctl returns. Each attempt checks the postmaster process, so a
server that dies during start fails at once, with its log, instead of after the wait. There is one deadline and no retry. The deadline
is AIGOV_PG_START_TIMEOUT seconds (default 180). Under oversubscription the previous fixed 60 s wait of `pg_ctl -w` was exceeded.

When AIGOV_PG_STARTUP_LOG names a file, one JSON line is appended per start: port, duration, load average before and after, and the
deadline, so that slow starts can be compared across runs.
"""

from __future__ import annotations

import fcntl
import json
import os
import socket
import subprocess
import tempfile
import time
from pathlib import Path

DEFAULT_TIMEOUT = float(os.environ.get("AIGOV_PG_START_TIMEOUT", "180"))
_HELD_PORTS: list = []


def reserve_port(attempts: int = 200) -> int:
    """A PostgreSQL port that no other invocation of this suite holds. The port is probed as free, then claimed by a lock file in the
    temporary directory (the same mechanism as the etcd port ranges). The lock is held until this process exits. The bind-then-release probe
    alone let two invocations take the same port (see the stress run that failed with 'Address already in use')."""
    import random

    for _ in range(attempts):
        # Below the ephemeral ranges of Linux (32768 to 60999) and macOS (49152 to 65535). An outgoing connection of another process
        # takes an ephemeral source port, so a port taken from that range can be claimed between the bind check and the server start
        # (run 46944839656, invocation r4-k9: 'could not bind IPv4 address 127.0.0.1: Address already in use' on port 46155). The
        # same reason sets the etcd ranges (conftest._free_etcd_port_base).
        port = random.randrange(10000, 30000)
        handle = open(Path(tempfile.gettempdir()) / f"aigov-pg-port-{port}.lock", "a+")  # noqa: SIM115
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            handle.close()
            continue
        try:
            with socket.socket() as probe:
                probe.bind(("127.0.0.1", port))  # fails if anything already listens on the port
        except OSError:
            fcntl.flock(handle, fcntl.LOCK_UN)
            handle.close()
            continue
        _HELD_PORTS.append(handle)
        return port
    raise RuntimeError("no free PostgreSQL port could be reserved")
PIDFILE_GRACE_SECONDS = 10.0


def _load() -> float:
    try:
        return round(os.getloadavg()[0], 2)
    except OSError:
        return -1.0


def _tail(path: Path, lines: int = 40) -> str:
    try:
        text = path.read_text(errors="replace").splitlines()
    except OSError:
        return "(no server log)"
    return "\n".join(text[-lines:])


def _postmaster_pid(data_dir: Path) -> int | None:
    try:
        return int((data_dir / "postmaster.pid").read_text().splitlines()[0])
    except (OSError, ValueError, IndexError):
        return None


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def start_server(pg_bin: Path, data_dir: Path, log: Path, port: int, env: dict, timeout: float | None = None) -> float:
    """Start the server in data_dir and return its start duration in seconds, or raise with the server log."""
    timeout = DEFAULT_TIMEOUT if timeout is None else timeout
    load_before = _load()
    started = time.monotonic()
    # -W: pg_ctl does not wait by default in this path. Its own wait (60 s) is the fixed wait this module replaces; readiness is
    # checked below, against the deadline, with the process checked at each attempt.
    launch = subprocess.run([str(pg_bin / "pg_ctl"), "start", "-W", "-D", str(data_dir), "-l", str(log)],
                            capture_output=True, text=True, env=env, timeout=60)
    if launch.returncode != 0:
        raise RuntimeError(f"pg_ctl start failed: {launch.stdout}{launch.stderr}\n--- server log ---\n{_tail(log)}")
    deadline = started + timeout
    while True:
        ready = subprocess.run([str(pg_bin / "pg_isready"), "-h", "127.0.0.1", "-p", str(port), "-t", "1"],
                               capture_output=True, text=True, env=env).returncode == 0
        if ready:
            break
        pid = _postmaster_pid(data_dir)
        if pid is None:
            if time.monotonic() - started > PIDFILE_GRACE_SECONDS:
                raise RuntimeError(f"no postmaster.pid after {PIDFILE_GRACE_SECONDS}s\n--- server log ---\n{_tail(log)}")
        elif not _alive(pid):
            raise RuntimeError(f"postmaster {pid} exited before accepting connections\n--- server log ---\n{_tail(log)}")
        if time.monotonic() >= deadline:
            raise TimeoutError(
                f"PostgreSQL on port {port} did not accept connections within {timeout:.0f}s "
                f"(load before start {load_before}, load now {_load()}, data {data_dir})\n--- server log ---\n{_tail(log)}")
        time.sleep(0.2)
    elapsed = round(time.monotonic() - started, 2)
    record = os.environ.get("AIGOV_PG_STARTUP_LOG")
    if record:
        with open(record, "a") as fh:
            fh.write(json.dumps({"port": port, "data": str(data_dir), "seconds": elapsed, "load_before": load_before,
                                 "load_after": _load(), "deadline_seconds": timeout}) + "\n")
    return elapsed
