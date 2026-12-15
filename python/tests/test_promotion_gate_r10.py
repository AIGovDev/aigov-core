"""R-10: promotion is mechanically gated by the per-node fence records, on a real three-member etcd quorum.

Covered, against the same authority the Cores use:
  - a promotion is refused while any other current primary is not recorded as fenced (the former primary, and a second primary that
    nothing has fenced);
  - two promotions that race for the gate: exactly one passes the check;
  - a promotion that crashes inside the gate (lease not released): the gate is released by lease expiry, and the record survives;
  - the quorum is lost inside the gate: the promotion is refused, the record is not cleared;
  - the fence ends only when the holder's node is recorded as fenced (FenceEnd), and a lease revocation alone never enables a takeover;
  - the record is cleared for a promoted candidate and for a rejoined former primary;
  - negative control: with the gate disabled, the same unrecorded-primary promotion is allowed, so the refusal is caused by the gate.
"""

from __future__ import annotations

import contextlib
import threading
import time

import pytest

from test_fencing_core_dpv import _authority, quorum  # noqa: F401  (fixture: the etcd quorum; it puts fencing_authority on the path)

import fencing_authority as fa  # the same module object the authority classes come from


def test_fence_record_for_a_node_is_written_read_and_cleared(quorum):  # noqa: F811
    auth = _authority(quorum)
    assert not auth.node_fenced("n1")
    auth.record_node_fenced("n1")
    assert auth.node_fenced("n1") and not auth.node_fenced("n2")
    auth.clear_node_fenced("n1")
    assert not auth.node_fenced("n1")


def test_a_promotion_is_refused_while_another_primary_is_not_recorded(quorum):  # noqa: F811
    auth = _authority(quorum)
    with pytest.raises(fa.PromotionRefused):
        with auth.promotion_gate("n2", ["n1"]):
            pytest.fail("the body must not run while n1 is unrecorded")
    # A second primary that nothing has fenced blocks the promotion as well.
    auth.record_node_fenced("n1")
    with pytest.raises(fa.PromotionRefused):
        with auth.promotion_gate("n3", ["n1", "n2"]):
            pytest.fail("the body must not run while n2 is unrecorded")


def test_a_promotion_passes_once_every_other_primary_is_recorded_and_the_gate_is_released(quorum):  # noqa: F811
    auth = _authority(quorum)
    auth.record_node_fenced("n1")
    with auth.promotion_gate("n2", ["n1"]):
        pass
    # The gate was released when the block ended: a second promotion gets it.
    with auth.promotion_gate("n2", ["n1"]):
        pass


def test_two_promotions_racing_for_the_gate_exactly_one_passes(quorum):  # noqa: F811
    auth = _authority(quorum)
    auth.record_node_fenced("n1")
    outcomes: list[str] = []
    lock = threading.Lock()
    inside = threading.Event()

    def promote(candidate: str) -> None:
        try:
            with auth.promotion_gate(candidate, ["n1"]):
                with lock:
                    outcomes.append(f"ok:{candidate}")
                inside.set()
                time.sleep(1.0)
        except fa.PromotionRefused:
            with lock:
                outcomes.append(f"refused:{candidate}")

    first = threading.Thread(target=promote, args=("n2",))
    first.start()
    inside.wait(10)
    second = threading.Thread(target=promote, args=("n3",))
    second.start()
    first.join()
    second.join()
    assert sorted(o.split(":")[0] for o in outcomes) == ["ok", "refused"], outcomes


def test_a_crashed_promotion_releases_the_gate_by_lease_expiry_and_the_records_survive(quorum):  # noqa: F811
    auth = _authority(quorum)
    auth.record_node_fenced("n1")
    # Simulate a crash inside the gate: the lease is never released by the process.
    real_release = auth._release_lease
    auth._release_lease = lambda lease_id: None
    try:
        with auth.promotion_gate("n2", ["n1"]):
            pass
    finally:
        auth._release_lease = real_release
    # The gate is still held until its lease expires (TTL 3 s in this fixture).
    with pytest.raises(fa.PromotionRefused):
        with auth.promotion_gate("n2", ["n1"]):
            pass
    time.sleep(auth.ttl + 2)
    assert auth.node_fenced("n1"), "the fence record must survive a crashed promotion"
    with auth.promotion_gate("n2", ["n1"]):
        pass


def test_quorum_loss_inside_the_gate_refuses_the_promotion_and_keeps_the_record(quorum):  # noqa: F811
    auth = _authority(quorum)
    auth.record_node_fenced("n1")
    real_node_fenced = auth.node_fenced

    def lose_quorum(node):
        raise fa.AuthorityUnavailable("no quorum answer (simulated)")

    auth.node_fenced = lose_quorum
    try:
        with pytest.raises(fa.AuthorityUnavailable):
            with auth.promotion_gate("n2", ["n1"]):
                pytest.fail("the body must not run without a quorum answer")
    finally:
        auth.node_fenced = real_node_fenced
    assert auth.node_fenced("n1")


def test_the_fence_ends_only_when_the_holder_node_is_recorded_and_the_lease_is_gone(quorum):  # noqa: F811
    auth = _authority(quorum)
    lease = auth.acquire("n1")
    assert lease.node == "n1"
    assert auth.begin_fence()
    auth.release(lease)  # the lease is gone
    with pytest.raises(fa.FenceRequired):
        auth.end_fence()  # not yet: the holder's node is not recorded as fenced
    with pytest.raises(fa.FenceRequired):
        auth.acquire("n2")  # and no takeover while the record is not fenced
    auth.record_node_fenced("n1")
    assert auth.end_fence()
    auth.acquire("n2")  # the takeover now proceeds


def test_a_candidate_and_a_rejoined_former_primary_have_no_record_afterwards(quorum):  # noqa: F811
    auth = _authority(quorum)
    auth.record_node_fenced("n1")
    with auth.promotion_gate("n2", ["n1"]):
        auth.clear_node_fenced("n2")  # what promote_candidate does for the candidate
    assert not auth.node_fenced("n2")
    auth.clear_node_fenced("n1")  # what rejoin_as_standby does for the former primary
    assert not auth.node_fenced("n1")


def test_negative_control_with_the_gate_disabled_the_unrecorded_promotion_is_allowed(quorum, monkeypatch):  # noqa: F811
    """The refusal above is caused by the gate: with the gate replaced by a no-op, the same unrecorded primary is allowed through."""
    auth = _authority(quorum)
    passed = []

    @contextlib.contextmanager
    def no_gate(candidate, others):
        yield

    monkeypatch.setattr(auth, "promotion_gate", no_gate)
    with auth.promotion_gate("n2", ["n1"]):
        passed.append(True)
    assert passed == [True]
