"""Two etcd test invocations running at the same time cannot interfere with each other.

Each invocation owns a port range, a directory, and a cluster token (conftest.py). These tests start two clusters side by side, prove that
killing or stopping one never touches the other, and run two complete etcd test suites concurrently.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from conftest import _free_etcd_port_base

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "fencing" / "etcd_cluster.sh"
ETCD = Path(os.environ.get("ETCD_BIN", "/opt/homebrew/opt/etcd/bin/etcd"))
ETCDCTL = os.environ.get("ETCDCTL_BIN", "/opt/homebrew/bin/etcdctl")
pytestmark = pytest.mark.skipif(not ETCD.exists(), reason="needs etcd")


def _env_for(directory: Path, base: int) -> dict:
    return {**os.environ, "FENCING_DIR": str(directory), "FENCING_PORT_BASE": str(base), "FENCING_CLUSTER_ID": f"iso-{base}"}


def _script(env: dict, *args: str) -> str:
    return subprocess.run([str(SCRIPT), *args], env=env, capture_output=True, text=True, timeout=60, check=True).stdout


def _members(directory: Path) -> int:
    out = subprocess.run(["ps", "-ww", "-axo", "command"], capture_output=True, text=True).stdout
    return sum(1 for line in out.splitlines() if f"{ETCD} --name m" in line and f"--data-dir {directory}/" in line)


def _wait_members(directory: Path, expected: int, timeout: float = 20.0) -> int:
    """SIGTERM is graceful: a stopping member may take a moment to exit. Wait for the count to settle, then return it."""
    deadline = time.time() + timeout
    count = _members(directory)
    while count != expected and time.time() < deadline:
        time.sleep(0.5)
        count = _members(directory)
    return count


def _healthy(base: int) -> bool:
    endpoints = ",".join(f"http://127.0.0.1:{base + i}" for i in range(3))
    r = subprocess.run([ETCDCTL, f"--endpoints={endpoints}", "endpoint", "health"], env={"ETCDCTL_API": "3", "PATH": os.environ["PATH"]},
                       capture_output=True, text=True, timeout=30)
    # etcdctl 3.4 writes its per-endpoint verdicts to stderr; 3.5 and later write them to stdout. Read both, and require exit 0.
    return r.returncode == 0 and (r.stdout + r.stderr).count("is healthy") == 3


def _readiness_report(directory: Path, base: int) -> str:
    """What a cluster looked like when it did not become healthy: client and peer port owners, each member's process state and CPU,
    and the last lines of each member's log (not the first). Diagnostics only: the bound and the assertion are unchanged."""
    lines = [f"cluster base={base} dir={directory} members={_members(directory)}"]
    for port in [base + i for i in range(3)] + [base + 10 + i for i in range(3)]:
        lsof = subprocess.run(["lsof", "-nP", f"-iTCP:{port}", "-sTCP:LISTEN"], capture_output=True, text=True).stdout.strip()
        lines.append(f"  port {port} ({'client' if port - base < 10 else 'peer'}) listeners: {lsof.splitlines()[-1] if lsof else 'none'}")
    endpoints = ",".join(f"http://127.0.0.1:{base + i}" for i in range(3))
    started = time.time()
    probe = subprocess.run([ETCDCTL, f"--endpoints={endpoints}", "endpoint", "health"],
                           env={"ETCDCTL_API": "3", "PATH": os.environ["PATH"]}, capture_output=True, text=True, timeout=30)
    # Same rule as _healthy(): etcdctl 3.4 writes its verdicts to stderr, 3.5 and later to stdout.
    healthy_count = (probe.stdout + probe.stderr).count("is healthy")
    lines.append(f"  probe endpoint health: exit={probe.returncode} took={time.time() - started:.1f}s is_healthy_count={healthy_count}")
    lines.extend("    out: " + t[:240] for t in probe.stdout.splitlines()[:6])
    lines.extend("    err: " + t[:240] for t in probe.stderr.splitlines()[:6])
    status = subprocess.run([ETCDCTL, f"--endpoints={endpoints}", "endpoint", "status", "--write-out=table"],
                            env={"ETCDCTL_API": "3", "PATH": os.environ["PATH"]}, capture_output=True, text=True, timeout=30)
    lines.extend("    status: " + t[:240] for t in (status.stdout + status.stderr).splitlines()[:12])
    ps = subprocess.run(["ps", "-ww", "-axo", "pid,stat,pcpu,etime,command"], capture_output=True, text=True).stdout
    for line in ps.splitlines():
        if f"{ETCD} --name m" in line and f"--data-dir {directory}/" in line:
            lines.append("  proc " + " ".join(line.split()[:4]) + " name=" + line.split("--name ")[1].split()[0])
    for log in sorted(directory.rglob("*.log"))[:6]:
        tail = log.read_text(errors="replace").splitlines()[-25:]
        lines.append(f"  log {log} ({len(tail)} lines, end of file):")
        lines.extend("    " + t[:240] for t in tail)
    return "\n".join(lines)

def test_killing_or_stopping_one_cluster_leaves_the_other_intact(tmp_path):
    base_a, base_b = _free_etcd_port_base(), _free_etcd_port_base()
    if base_a == base_b:
        pytest.skip("two identical port bases were drawn; the next run draws again")
    dir_a, dir_b = tmp_path / "cluster-a", tmp_path / "cluster-b"
    env_a, env_b = _env_for(dir_a, base_a), _env_for(dir_b, base_b)
    try:
        _script(env_a, "start")
        _script(env_b, "start")
        deadline = time.time() + 40
        while time.time() < deadline and not (_healthy(base_a) and _healthy(base_b)):
            time.sleep(0.5)
        if not (_healthy(base_a) and _healthy(base_b)):
            # Diagnostics only (the bound and the assertion are unchanged): which members exist, what their logs say, and who listens on the ports.
            raise AssertionError(_readiness_report(dir_a, base_a) + "\n" + _readiness_report(dir_b, base_b))
        assert _members(dir_a) == 3 and _members(dir_b) == 3

        _script(env_a, "kill", "m1")
        assert _members(dir_a) == 2
        assert _members(dir_b) == 3, "killing a member of cluster A must not touch cluster B"
        assert _healthy(base_b)

        _script(env_a, "stop")
        assert _wait_members(dir_a, 0) == 0, "stopping cluster A must stop its own members"
        assert _members(dir_b) == 3, "stopping cluster A must not stop cluster B"
        assert _healthy(base_b)
    finally:
        _script(env_a, "stop")
        _script(env_b, "stop")


def test_two_complete_etcd_suites_run_concurrently_and_both_pass(tmp_path):
    """Two independent pytest invocations of the fencing suite, at the same time, each with its own cluster."""
    procs = []
    for i in range(2):
        env = {**os.environ}
        env.pop("FENCING_DIR", None)  # each child draws its own directory and port range from its own conftest
        env.pop("FENCING_PORT_BASE", None)
        env["AIGOV_TEST_OWNER_ID"] = ""
        env.pop("AIGOV_TEST_OWNER_ID", None)
        procs.append(subprocess.Popen(
            [sys.executable, "-m", "pytest", "test_fencing_etcd_dpv.py", "-q", "-p", "no:cacheprovider", "--timeout=300",
             f"--basetemp={tmp_path / f'child-{i}'}"],
            cwd=Path(__file__).resolve().parent, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        ))
    outputs = []
    for p in procs:
        out, _ = p.communicate(timeout=900)
        outputs.append(out)
    for out, p in zip(outputs, procs):
        assert p.returncode == 0, out[-2000:]
        assert " passed" in out.splitlines()[-1], out[-500:]
