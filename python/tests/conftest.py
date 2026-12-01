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
    _isolate_etcd(config)


def pytest_sessionfinish(session, exitstatus) -> None:
    """Drop the databases this run created, after success or failure. Other databases on the server are never touched."""
    import os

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


def _free_etcd_port_base(attempts: int = 200) -> int:
    """A base port with six free ports: client base+0..2 and peer base+10..12 on 127.0.0.1."""
    import random
    import socket

    for _ in range(attempts):
        base = random.randrange(20000, 56000, 100)
        socks = []
        try:
            for offset in (0, 1, 2, 10, 11, 12):
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.bind(("127.0.0.1", base + offset))
                socks.append(s)
            return base
        except OSError:
            continue
        finally:
            for s in socks:
                s.close()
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


def pytest_unconfigure(config) -> None:
    """Stop only this invocation's etcd members, and remove only this invocation's directory."""
    import os
    import shutil
    import subprocess
    import time
    from pathlib import Path

    fdir = os.environ.get("FENCING_DIR", "")
    if not fdir or not Path(fdir).name.startswith("aigov-fencing-"):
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
