"""R-10: the authority refuses a takeover unless the fence record says the previous holder was fenced.

Runs against the real three-member etcd cluster of test_fencing_etcd_dpv (the same fixture and environment). Skipped without it.
Covers: initialization, a lease revoked without a fence (refused), a fence that is recorded (accepted), concurrent acquisition
(exactly one winner), an interrupted fence (refused until it completes), quorum loss during a fence (fails closed), and a
fence racing an acquisition (the compare-and-set refuses the stale one).
"""

from __future__ import annotations

import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python" / "aigov_py"))
import fencing_authority as fa  # noqa: E402
from test_fencing_etcd_dpv import ENDPOINTS, _cluster, _members_alive, _wait_quorum  # noqa: E402,F401
from test_fencing_etcd_dpv import cluster  # noqa: E402,F401  (fixture)


def _authority(name: str, ttl: int = 3) -> fa.Authority:
    return fa.Authority(ENDPOINTS, cluster=name, ttl_seconds=ttl, timeout=3.0)


def test_acquire_refused_before_the_fence_record_is_initialized(cluster):
    a = _authority(cluster)
    with pytest.raises(fa.FenceRequired) as err:
        a.acquire("n1")
    assert "not initialized" in str(err.value)
    assert a.initialize() is True
    assert a.initialize() is False  # idempotent
    assert a.fence_record()[0] == "fenced"


def test_a_revoked_lease_alone_does_not_allow_a_takeover(cluster):
    a = _authority(cluster)
    a.initialize()
    lease = a.acquire("n1")
    a.revoke_current()  # the lease is revoked, but nothing is fenced
    assert a.fence_record()[0] == "held"
    with pytest.raises(fa.FenceRequired):
        a.acquire("n2")
    with pytest.raises(fa.FenceRequired):
        a.fence_current()  # the holder's node is not recorded as fenced: the lease record cannot complete
    assert a.fence_record()[0] == "fencing"
    a.record_node_fenced("n1")  # the holder is physically stopped and recorded (R-10)
    assert a.fence_current() is True
    assert a.fence_current() is False  # idempotent once fenced
    successor = a.acquire("n2")
    assert successor.epoch > lease.epoch


def test_concurrent_acquisition_after_a_fence_has_exactly_one_winner(cluster):
    a = _authority(cluster)
    a.initialize()
    holder = a.acquire("n0")
    a.revoke_current()
    a.record_node_fenced("n0")
    a.fence_current()
    results: list[str] = []
    lock = threading.Lock()

    def attempt(node: str) -> None:
        try:
            a.acquire(node)
            outcome = "won"
        except fa.NotLeader as exc:
            outcome = type(exc).__name__
        with lock:
            results.append(outcome)

    threads = [threading.Thread(target=attempt, args=(f"c{i}",)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count("won") == 1, results
    assert all(r == "NotLeader" for r in results if r != "won"), results
    assert holder.node == "n0"


def test_an_interrupted_fence_refuses_takeover_until_it_completes(cluster, monkeypatch):
    a = _authority(cluster)
    a.initialize()
    a.acquire("n1")
    real_post = a._post

    def interrupt_on_lease_revoke(path, body):
        if path == "/v3/lease/revoke":
            raise RuntimeError("simulated crash after fencing began and before the lease was revoked")
        return real_post(path, body)

    monkeypatch.setattr(a, "_post", interrupt_on_lease_revoke)
    with pytest.raises(RuntimeError):
        a.fence_current()
    monkeypatch.setattr(a, "_post", real_post)
    assert a.fence_record()[0] == "fencing"
    with pytest.raises(fa.FenceRequired):
        _authority(cluster).acquire("n2")
    a.record_node_fenced("n1")
    assert a.fence_current() is True  # resumed by a later fence, once the holder's node is recorded
    assert a.fence_record()[0] == "fenced"
    _authority(cluster).acquire("n2")


def test_quorum_loss_during_a_fence_fails_closed_and_leaves_the_record_refused(cluster):
    a = _authority(cluster)
    a.initialize()
    a.acquire("n1")
    _cluster("kill", "m2")
    _cluster("kill", "m3")
    try:
        assert _members_alive() == 1, "the test must run with exactly one member left"
        with pytest.raises(fa.AuthorityUnavailable):
            a.fence_current()
    finally:
        _cluster("restart", "m2")
        _cluster("restart", "m3")
        _wait_quorum()
    assert a.fence_record()[0] in ("held", "fencing")
    with pytest.raises(fa.FenceRequired):
        _authority(cluster).acquire("n2")


def test_a_fence_that_races_an_acquisition_is_refused_by_the_compare_and_set(cluster, monkeypatch):
    """Acquire reads the record as fenced; a fence then changes it before the acquire transaction: the transaction must refuse."""
    a = _authority(cluster)
    a.initialize()
    a.acquire("n1")
    a.revoke_current()
    a.record_node_fenced("n1")
    a.fence_current()
    b = _authority(cluster)
    real_fence_record = b.fence_record
    raced = {"done": False}

    def stale_then_fence(*args, **kwargs):
        record = real_fence_record(*args, **kwargs)
        if not raced["done"]:
            raced["done"] = True
            # Another actor begins a fence (the record moves to fencing) between the read and the acquisition transaction.
            b._put_gen(record[2], {"state": "fencing", "lease": record[1], "node": "n1"}, what="the race")
        return record

    monkeypatch.setattr(b, "fence_record", stale_then_fence)
    with pytest.raises(fa.NotLeader):
        b.acquire("n2")
    assert a.fence_record()[0] == "fencing"
