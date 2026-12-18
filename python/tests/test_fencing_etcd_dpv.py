"""Quorum-backed fencing authority over a real three-member etcd cluster (scripts/fencing/etcd_cluster.sh).

Each test runs against the local cluster. Members are killed and restarted with real processes. Skipped unless etcd is installed and
FENCING_DIR is set to a writable scratch directory.
"""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python" / "aigov_py"))
import fencing_authority as fa  # noqa: E402

SCRIPT = ROOT / "scripts" / "fencing" / "etcd_cluster.sh"
ETCD = Path(os.environ.get("ETCD_BIN", "/opt/homebrew/opt/etcd/bin/etcd"))
DIR = os.environ.get("FENCING_DIR", "")
BASE = int(os.environ.get("FENCING_PORT_BASE", "23790"))
ENDPOINTS = [f"http://127.0.0.1:{BASE + i}" for i in range(3)]

pytestmark = pytest.mark.skipif(not (ETCD.exists() and DIR), reason="needs etcd and FENCING_DIR")


def _cluster(cmd: str, *args: str) -> None:
    if not ETCD.is_file() or not DIR:
        pytest.skip("needs etcd and FENCING_DIR")
    env = {**os.environ, "FENCING_DIR": DIR}  # FENCING_PORT_BASE and FENCING_CLUSTER_ID are inherited from this invocation
    subprocess.run([str(SCRIPT), cmd, *args], env=env, check=True, capture_output=True, timeout=60)


def _wait_quorum(timeout: float = 30.0) -> None:
    """Wait until a linearizable read succeeds (quorum formed)."""
    a = fa.Authority(ENDPOINTS, cluster=f"ready-{uuid.uuid4().hex[:6]}")
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            a.current()
            return
        except fa.AuthorityUnavailable:
            time.sleep(0.5)
    # Show what the members logged and which of them are alive, so the failure explains itself. The directory is this invocation's own.
    events = Path(DIR) / "cluster-events.log"
    history = events.read_text(errors="replace").splitlines()[-30:] if events.exists() else ["<no event log>"]
    detail = ["events: " + " | ".join(history)]
    for m in ("m1", "m2", "m3"):
        log = Path(DIR) / m / "etcd.log"
        tail = log.read_text(errors="replace").splitlines()[-6:] if log.exists() else ["<no log>"]
        detail.append(f"{m}: {tail}")
    raise RuntimeError(
        f"etcd quorum did not form on ports {BASE}-{BASE + 12} within {timeout}s; members alive={_members_alive()}; "
        + " | ".join(detail)
    )


@pytest.fixture()
def cluster():
    _cluster("start")
    _wait_quorum()
    try:
        yield f"c-{uuid.uuid4().hex[:8]}"
    finally:
        for m in ("m1", "m2", "m3"):
            _cluster("stop-member", m)  # graceful stop of any survivor (SIGTERM), so its WAL is closed cleanly before the restart
            _cluster("restart", m)
        _wait_quorum()


def _members_alive() -> int:
    """Count live etcd member processes of this invocation's cluster, so a quorum-loss test can prove that the quorum really is gone."""
    out = subprocess.run(["ps", "-ww", "-axo", "command"], capture_output=True, text=True).stdout
    return sum(1 for line in out.splitlines() if f"{ETCD} --name m" in line and f"--data-dir {DIR}/" in line)


def _authority(name: str, ttl: int = 3) -> fa.Authority:
    authority = fa.Authority(ENDPOINTS, cluster=name, ttl_seconds=ttl, timeout=3.0)
    authority.initialize()  # the fence record exists before the first acquisition (R-10); idempotent
    return authority


def test_one_leader_and_epochs_increase_across_leaderships(cluster):
    a = _authority(cluster)
    l1 = a.acquire("n1")
    with pytest.raises(fa.NotLeader):
        a.acquire("n2")
    a.release(l1)
    a.record_node_fenced("n1")  # the holder is physically stopped and recorded (R-10)
    a.fence_current()  # the former holder is stopped; its fence is recorded (R-10)
    l2 = a.acquire("n2")
    l3 = None
    a.release(l2)
    a.record_node_fenced("n2")  # the holder is physically stopped and recorded (R-10)
    a.fence_current()  # the former holder is stopped; its fence is recorded (R-10)
    l3 = a.acquire("n3")
    assert l1.epoch < l2.epoch < l3.epoch
    a.release(l3)
    a.record_node_fenced("n3")  # the holder is physically stopped and recorded (R-10)
    a.fence_current()  # the former holder is stopped; its fence is recorded (R-10)


def test_concurrent_promotion_has_exactly_one_winner(cluster):
    a = _authority(cluster, ttl=10)
    results: list = []
    lock = threading.Lock()

    def attempt(i: int) -> None:
        try:
            lease = a.acquire(f"cand-{i}")
            with lock:
                results.append(("won", lease))
        except fa.NotLeader:
            with lock:
                results.append(("lost", None))

    threads = [threading.Thread(target=attempt, args=(i,)) for i in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    winners = [r for r in results if r[0] == "won"]
    assert len(winners) == 1, results
    assert len([r for r in results if r[0] == "lost"]) == 9
    a.release(winners[0][1])


def test_renewed_lease_keeps_authority_and_expired_lease_transfers_it(cluster):
    a = _authority(cluster, ttl=3)
    lease = a.acquire("n1")
    for _ in range(4):  # about twelve seconds, four TTLs
        a.renew(lease)
        time.sleep(1)
        a.require(lease)
    # Stop renewing: the lease expires, the key goes, and a new candidate takes a new epoch.
    fa.wait_for_expiry(a, lease, timeout=30)
    with pytest.raises(fa.FenceRequired):
        a.acquire("n2")  # an expired lease alone is not a fence (R-10)
    a.record_node_fenced("n1")  # the holder is physically stopped and recorded (R-10)
    a.fence_current()  # the crashed holder is stopped and fenced
    successor = a.acquire("n2")
    assert successor.epoch > lease.epoch
    with pytest.raises(fa.NotLeader):
        a.require(lease)
    a.release(successor)
    a.record_node_fenced("n2")  # the holder is physically stopped and recorded (R-10)
    a.fence_current()  # the former holder is stopped; its fence is recorded (R-10)


def test_a_stale_epoch_is_rejected_by_the_executor_after_promotion(cluster):
    a = _authority(cluster, ttl=10)
    old = a.acquire("old-primary")
    a.release(old)  # the old holder loses authority (for example, it is fenced)
    a.record_node_fenced("old-primary")  # the holder is physically stopped and recorded (R-10)
    a.fence_current()  # the former holder is stopped; its fence is recorded (R-10)
    new = a.acquire("new-primary")
    assert fa.executor_accepts(a, new.epoch)
    assert not fa.executor_accepts(a, old.epoch), "an authorization from the old epoch must not be accepted"
    a.release(new)
    a.record_node_fenced("new-primary")  # the holder is physically stopped and recorded (R-10)
    a.fence_current()  # the former holder is stopped; its fence is recorded (R-10)


def test_replayed_and_delayed_epoch_tokens_are_rejected(cluster):
    a = _authority(cluster, ttl=10)
    first = a.acquire("n1")
    captured_epoch = first.epoch  # a token captured while n1 led
    a.release(first)
    a.record_node_fenced("n1")  # the holder is physically stopped and recorded (R-10)
    a.fence_current()  # the former holder is stopped; its fence is recorded (R-10)
    second = a.acquire("n2")
    # The captured token is replayed after promotion, and a delayed copy of it arrives later. Both carry the old epoch.
    for _ in range(3):
        assert not fa.executor_accepts(a, captured_epoch)
    assert fa.executor_accepts(a, second.epoch)
    a.release(second)
    a.record_node_fenced("n2")  # the holder is physically stopped and recorded (R-10)
    a.fence_current()  # the former holder is stopped; its fence is recorded (R-10)


def test_one_member_down_keeps_authority_and_epoch(cluster):
    a = _authority(cluster, ttl=10)
    lease = a.acquire("n1")
    _cluster("kill", "m1")
    # Availability expectation: after one member stops, the remaining two re-form a quorum. The election takes a bounded, load-
    # dependent time, so wait (up to 30 s) for a linearizable read to succeed instead of sleeping a fixed 2 s. Then the fence
    # check must pass in one read; if the quorum never answers, the wait fails the test.
    _wait_quorum(timeout=30.0)
    a.require(lease)  # a two-of-three quorum still answers
    assert fa.executor_accepts(a, lease.epoch)
    a.release(lease)
    a.record_node_fenced("n1")  # the holder is physically stopped and recorded (R-10)
    a.fence_current()  # the former holder is stopped; its fence is recorded (R-10)


def test_quorum_loss_fails_closed_for_every_action(cluster):
    a = _authority(cluster, ttl=10)
    lease = a.acquire("n1")
    _cluster("kill", "m1")
    _cluster("kill", "m2")
    time.sleep(2)
    assert _members_alive() == 1, "the test must run with exactly one member left"
    # Only one member is left, so there is no quorum. Nothing may be granted: no check passes, no acquisition succeeds.
    with pytest.raises(fa.AuthorityUnavailable):
        a.require(lease)
    with pytest.raises(fa.AuthorityUnavailable):
        fa.executor_accepts(a, lease.epoch)
    with pytest.raises(fa.AuthorityUnavailable):
        _authority(cluster, ttl=10).acquire("n2")
    _cluster("restart", "m1")
    _cluster("restart", "m2")
    _wait_quorum()


def test_a_partitioned_stale_leader_cannot_act_after_the_quorum_heals(cluster):
    """The old leader is cut off from the quorum (two members down). Its lease expires. The majority elects a new leader. When the
    old leader's view is restored, its epoch is no longer current and it must not act."""
    a = _authority(cluster, ttl=3)
    old = a.acquire("old-leader")
    _cluster("kill", "m2")
    _cluster("kill", "m3")
    time.sleep(1)
    assert _members_alive() == 1, "the test must run with exactly one member left"
    with pytest.raises(fa.AuthorityUnavailable):
        a.require(old)  # the partitioned leader cannot confirm authority: fail closed
    _cluster("restart", "m2")
    _cluster("restart", "m3")
    _wait_quorum()
    fa.wait_for_expiry(a, old, timeout=40)
    a.record_node_fenced("old-leader")  # the holder is physically stopped and recorded (R-10)
    a.fence_current()  # the stale leader is stopped (its node is fenced) and the fence is recorded before any takeover (R-10)
    new = a.acquire("new-leader")
    assert new.epoch > old.epoch
    with pytest.raises(fa.NotLeader):
        a.require(old)
    assert not fa.executor_accepts(a, old.epoch)
    a.release(new)
    a.record_node_fenced("new-leader")  # the holder is physically stopped and recorded (R-10)
    a.fence_current()  # the former holder is stopped; its fence is recorded (R-10)


def test_coordinator_member_restart_does_not_change_the_epoch(cluster):
    a = _authority(cluster, ttl=10)
    lease = a.acquire("n1")
    _cluster("kill", "m3")
    _cluster("restart", "m3")
    _wait_quorum()
    assert a.current() == (lease.epoch, "n1")
    a.release(lease)
    a.record_node_fenced("n1")  # the holder is physically stopped and recorded (R-10)
    a.fence_current()  # the former holder is stopped; its fence is recorded (R-10)
