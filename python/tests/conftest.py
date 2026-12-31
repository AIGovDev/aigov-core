from __future__ import annotations

import sys
from pathlib import Path


def pytest_configure(config) -> None:
    """
    Ensure tests import the in-repo Python package, not an installed PyPI build.

    This keeps `python -m pytest -q` deterministic when a different `aigov-py` version is
    installed globally in the active interpreter environment.
    """
    repo_root = Path(__file__).resolve().parents[2]
    python_root = repo_root / "python"
    sys.path.insert(0, str(python_root))
    # Every run has an owner. Databases it creates carry the owner's name, and only those are cleaned up.
    import pg_guard

    pg_guard.claim_owner()
    _require_disk_headroom()
    _isolate_etcd(config)
    # A session that ends with an interrupt may not reach pytest_sessionfinish. Normal interpreter exit still runs atexit.
    import atexit

    atexit.register(_reap_at_exit)


def _reap_at_exit() -> None:
    import os

    owner = os.environ.get("AIGOV_TEST_OWNER_ID", "")
    if owner:
        _reap_invocation_processes(owner)


# A fencing cluster preallocates 64 MB of WAL per member, and PostgreSQL clusters and Core ledgers write alongside. When the disk is
# nearly full, etcd dies with "no space left on device" in the middle of a test. Refuse at the start instead, with the reason.
MIN_FREE_BYTES = 8 * 1024**3  # a full run peaks near 6 GB (PostgreSQL clusters, retained WAL, etcd preallocation)


def _require_disk_headroom() -> None:
    import os
    import shutil
    import tempfile

    import pytest

    # A nested invocation (a test that starts its own pytest) inherits a parent that has already checked the disk.
    if os.environ.get("AIGOV_TEST_DISK_CHECKED") == "1":
        return
    free = shutil.disk_usage(tempfile.gettempdir()).free
    if free >= MIN_FREE_BYTES:
        os.environ["AIGOV_TEST_DISK_CHECKED"] = "1"
    if free < MIN_FREE_BYTES:
        raise pytest.UsageError(
            f"only {free // 1024**2} MiB free in {tempfile.gettempdir()}; the test suite needs {MIN_FREE_BYTES // 1024**2} MiB. "
            "Free disk space, then rerun."
        )


def _command_line(pid: int) -> str:
    """The command line of a process: /proc on Linux, ps elsewhere (macOS has no /proc)."""
    import subprocess

    try:
        with open(f"/proc/{pid}/cmdline", "rb") as fh:
            return fh.read().replace(b"\0", b" ").decode(errors="replace")[:160]
    except OSError:
        pass
    out = subprocess.run(["ps", "-ww", "-o", "command=", "-p", str(pid)], capture_output=True, text=True).stdout.strip()
    return out[:160] if out else "(exited before its command line was read)"


def _keep_etcd_member_logs(session) -> None:
    """A failed invocation keeps its etcd member logs in its own evidence directory. The cluster directory is removed at the end of the
    session, so without this copy the logs of a failed quorum are lost."""
    import os
    import shutil
    from pathlib import Path

    fdir = os.environ.get("FENCING_DIR", "")
    if not fdir or not Path(fdir).name.startswith("aigov-fencing-"):
        return
    try:
        target = Path(session.config._tmp_path_factory.getbasetemp()) / "etcd-member-logs"
    except Exception:  # noqa: BLE001 - evidence is best effort; the failure itself is still reported
        return
    target.mkdir(parents=True, exist_ok=True)
    for member in ("m1", "m2", "m3"):
        log = Path(fdir) / member / "etcd.log"
        if log.exists():
            shutil.copy(log, target / f"{member}.log")
    events = Path(fdir) / "cluster-events.log"
    if events.exists():
        shutil.copy(events, target / "cluster-events.log")


def _stop_invocation_etcd() -> None:
    """Stop the etcd cluster of this invocation (its own data directory and port range), if it has one."""
    import os
    import subprocess
    from pathlib import Path

    fdir = os.environ.get("FENCING_DIR", "")
    if not fdir or not Path(fdir).name.startswith("aigov-fencing-"):
        return
    script = Path(__file__).resolve().parents[2] / "scripts" / "fencing" / "etcd_cluster.sh"
    if script.exists():
        subprocess.run([str(script), "stop"], env=os.environ.copy(), capture_output=True, timeout=60)
    # The script sends SIGTERM and returns at once. Wait for this cluster's members to exit, so that the sweep reports only processes
    # that really did not stop. A member still shutting down is not a leak.
    import time

    deadline = time.time() + 15
    while time.time() < deadline:
        if subprocess.run(["pgrep", "-f", "--", fdir], capture_output=True).returncode != 0:
            return
        time.sleep(0.2)


def pytest_sessionfinish(session, exitstatus) -> None:
    """Drop the databases this run created, after success or failure. Other databases on the server are never touched.

    First, stop every process this invocation started and left running (a test that failed before its own cleanup, or a subprocess that
    no fixture tracked). A leak is reported, not silently hidden.
    """
    import os

    owner = os.environ.get("AIGOV_TEST_OWNER_ID", "")
    if exitstatus != 0:
        _keep_etcd_member_logs(session)
    # This invocation's own etcd cluster is stopped first, so the sweep below reports only what is really left over. It was
    # previously stopped in pytest_unconfigure, which runs after the sweep, so every fencing run reported its three members as leaks.
    _stop_invocation_etcd()
    if owner:
        # Read each command line before the processes are stopped, so a leak can be traced to the fixture that started it.
        commands = {pid: _command_line(pid) for pid in _invocation_processes(owner)}
        leaked = _reap_invocation_processes(owner)
        if leaked:
            names = [f"{pid}: {commands.get(pid, '(started after the sweep began)')}" for pid in leaked]
            print(f"test cleanup: {len(leaked)} process(es) of this run were still running and had to be killed:\n  " + "\n  ".join(names))

    admin = os.environ.get("AIGOV_TEST_PG_ADMIN_URL", "")
    if not admin:
        return
    import pg_guard

    try:
        dropped = pg_guard.drop_owned_databases(admin, pg_guard.owner_id())
    except pg_guard.UnsafeTarget as exc:
        print(f"test cleanup skipped: {exc}")
        return
    if dropped:
        print(f"test cleanup: dropped {len(dropped)} database(s) owned by this run")


_ETCD_PORT_LOCKS: list = []


def _free_etcd_port_base(attempts: int = 200) -> int:
    """Reserve a base port with six free ports: client base+0..2 and peer base+10..12 on 127.0.0.1.

    The range is reserved by an exclusive lock on a per-range file, held until this invocation ends. A check that only binds the
    ports and then releases them is racy: a second invocation can take the same range before this one starts its members. The lock
    makes the reservation exclusive between invocations; the bind check still confirms that nothing else listens on the ports.
    """
    import fcntl
    import random
    import socket
    import tempfile
    from pathlib import Path

    lock_dir = Path(tempfile.gettempdir())
    for _ in range(attempts):
        # Below the ephemeral range of Linux (32768 to 60999) and macOS (49152 to 65535). An outgoing connection of another process takes an
        # ephemeral source port, so a member port drawn from that range could be taken after the bind check passed (see the failing
        # invocations of run 46918760278, which had no member logs to show which port was taken).
        base = random.randrange(10000, 30000, 100)
        lock_path = lock_dir / f"aigov-etcd-ports-{base}.lock"
        handle = open(lock_path, "w")  # noqa: SIM115 - held for the invocation's lifetime
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            handle.close()
            continue
        socks = []
        try:
            for offset in (0, 1, 2, 10, 11, 12):
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.bind(("127.0.0.1", base + offset))
                socks.append(sock)
        except OSError:
            for sock in socks:
                sock.close()
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
            handle.close()
            continue
        for sock in socks:
            sock.close()
        _ETCD_PORT_LOCKS.append((handle, lock_path))
        return base
    raise RuntimeError("no free port range for the etcd test cluster")


def _isolate_etcd(config) -> None:
    """Every invocation owns its etcd cluster: a fresh port range, a fresh directory, and a fresh cluster token."""
    import os
    import tempfile

    import pg_guard

    owner = pg_guard.claim_owner()
    os.environ["FENCING_PORT_BASE"] = str(_free_etcd_port_base())
    os.environ["FENCING_DIR"] = tempfile.mkdtemp(prefix=f"aigov-fencing-{owner}-")
    os.environ["FENCING_CLUSTER_ID"] = f"aigov-{owner}"


def _release_etcd_port_locks() -> None:
    """Release this invocation's port reservations after its cluster is stopped."""
    import fcntl

    while _ETCD_PORT_LOCKS:
        handle, _lock_path = _ETCD_PORT_LOCKS.pop()
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        finally:
            # The lock file is kept. Unlinking it after release would let a second invocation lock a new file at the same path while a
            # third still holds the old inode, so two invocations could own one range. The files are a few bytes each.
            handle.close()


def _process_environment(pid: int) -> str:
    """The environment of one process, as text. On Linux it is read from /proc; on macOS, from ps (the all-process listing does not
    show environments there, so each process is asked for its own)."""
    import subprocess
    import sys
    from pathlib import Path

    if sys.platform.startswith("linux"):
        try:
            return Path(f"/proc/{pid}/environ").read_bytes().replace(b"\0", b" ").decode(errors="replace")
        except OSError:
            return ""
    out = subprocess.run(["ps", "eww", "-p", str(pid), "-o", "command="], capture_output=True, text=True)
    return out.stdout


def _invocation_processes(owner: str) -> list[int]:
    """Processes whose environment names this invocation's owner. Every process this invocation starts inherits the owner, so this is
    exactly the set of processes the invocation is responsible for. The current process is never included."""
    import os
    import subprocess

    pids = [int(p) for p in subprocess.run(["ps", "-axo", "pid="], capture_output=True, text=True).stdout.split()]
    needle = f"AIGOV_TEST_OWNER_ID={owner}"
    # Ancestors are never candidates: a shell that runs this invocation can carry the same owner in its environment, and it must
    # not be ended by the invocation's own cleanup.
    ancestors = set()
    ppid = os.getppid()
    while ppid > 1 and ppid not in ancestors:
        ancestors.add(ppid)
        out = subprocess.run(["ps", "-o", "ppid=", "-p", str(ppid)], capture_output=True, text=True).stdout.strip()
        ppid = int(out) if out.isdigit() else 0
    mine = []
    for pid in pids:
        if pid == os.getpid() or pid in ancestors:
            continue
        if needle in _process_environment(pid).split():
            # Python's multiprocessing resource tracker is a helper of this process. It exits with its parent, is not a resource this
            # invocation created (no database, cluster, or Core), and is not reported as a leak.
            if "multiprocessing.resource_tracker" in _command_line(pid):
                continue
            mine.append(pid)
    return mine


def _reap_invocation_processes(owner: str) -> list[int]:
    """Terminate, then kill, the processes of this invocation that are still running. Returns every pid found running at session end."""
    import os
    import signal
    import time

    left = _invocation_processes(owner)
    for pid in left:
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
    deadline = time.time() + 5
    while time.time() < deadline and _invocation_processes(owner):
        time.sleep(0.2)
    for pid in _invocation_processes(owner):
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    # Every process found running at session end is reported: a leak is a leak even when SIGTERM was enough to stop it.
    return left


def pytest_unconfigure(config) -> None:
    """Stop only this invocation's etcd members, and remove only this invocation's directory."""
    import os
    import shutil
    import subprocess
    import time
    from pathlib import Path

    fdir = os.environ.get("FENCING_DIR", "")
    if not fdir or not Path(fdir).name.startswith("aigov-fencing-"):
        _release_etcd_port_locks()
        return
    script = Path(__file__).resolve().parents[2] / "scripts" / "fencing" / "etcd_cluster.sh"
    if script.exists():
        subprocess.run([str(script), "stop"], env=os.environ.copy(), capture_output=True, timeout=60)
    # SIGTERM is graceful. Wait for this invocation's members to exit, and only then force-kill any that remain, matched by this
    # invocation's own data directory. Members of other invocations are never matched.
    etcd = os.environ.get("ETCD_BIN", "/opt/homebrew/opt/etcd/bin/etcd")
    needle = f"{etcd} --name m"
    deadline = time.time() + 20
    mine: list[str] = []
    while time.time() < deadline:
        out = subprocess.run(["ps", "-ww", "-axo", "pid,command"], capture_output=True, text=True).stdout
        mine = [line.split()[0] for line in out.splitlines() if needle in line and f"--data-dir {fdir}/" in line]
        if not mine:
            break
        time.sleep(0.5)
    for pid in mine:
        subprocess.run(["kill", "-9", pid], capture_output=True)
    shutil.rmtree(fdir, ignore_errors=True)
    _release_etcd_port_locks()


def pytest_collection_modifyitems(config, items) -> None:
    """Apply the reviewed dispositions of tests that fail on the hybrid contract (hybrid_migration_dispositions.json).

    A disposition is explicit and visible: a skipped test reports its reason, and a strict expected failure fails the run if it starts
    passing, so a fix is never silently absorbed. No entry is counted as a pass.
    """
    import json

    import pytest

    path = Path(__file__).resolve().parent / "hybrid_migration_dispositions.json"
    entries = {e["nodeid"]: e for e in json.loads(path.read_text(encoding="utf-8"))["entries"]}
    used = set()
    for item in items:
        entry = entries.get(item.nodeid)
        if entry is None:
            continue
        used.add(item.nodeid)
        if entry["kind"] == "xfail":
            item.add_marker(pytest.mark.xfail(strict=True, reason=entry["reason"]))
        else:
            item.add_marker(pytest.mark.skip(reason=entry["reason"]))
    # Only entries whose file this run collected can be checked: a partial run does not collect the other files.
    collected_files = {item.nodeid.split("::", 1)[0] for item in items}
    missing = sorted(n for n in set(entries) - used if n.split("::", 1)[0] in collected_files)
    if missing:
        raise pytest.UsageError(f"disposition entries name tests that were not collected: {missing[:3]}")


def pytest_ignore_collect(collection_path, config) -> bool:
    """Modules excluded from collection pending migration. Each has a reason in hybrid_migration_dispositions.json; none counts as a pass."""
    import json

    path = Path(__file__).resolve().parent / "hybrid_migration_dispositions.json"
    rel = Path(collection_path).resolve().relative_to(Path(__file__).resolve().parent.parent).as_posix()
    for entry in json.loads(path.read_text(encoding="utf-8")).get("module_exclusions", []):
        if entry["module"] == rel:
            return True
    return False
