"""Fenced execution at the target boundary, against real PostgreSQL (the target) and the real etcd quorum (the authority).

Covers: authority change between validation and execution; delayed and replayed requests; concurrent writers; concurrent promotion; a
partitioned target; a lost quorum; unsupported targets; unfenced requests; and one end-to-end run with an authorization signed by a real Core.
"""

from __future__ import annotations

import sys
import threading
import uuid
from pathlib import Path

import pytest
from test_fencing_core_dpv import (  # noqa: F401
    _authority,
    _authorize,
    _revoke_leader,
    _start_core,
    quorum,
)
from test_pg_multihost_http import ADMIN_URL, database  # noqa: F401

SCHEMA_SQL = (Path(__file__).resolve().parent / "fixtures" / "fenced_target_schema.sql").read_text()
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python" / "aigov_py"))
import fenced_target as ft
import fencing_authority as fa

pytestmark = pytest.mark.skipif(not ADMIN_URL, reason="needs AIGOV_TEST_PG_ADMIN_URL")


@pytest.fixture()
def target(database):  # noqa: F811
    t = ft.FencedTarget(database)
    t.install(SCHEMA_SQL)
    return t


def _resource() -> str:
    return f"res-{uuid.uuid4().hex[:8]}"


def test_authority_change_between_validation_and_execution_is_refused_by_the_target(target, quorum):  # noqa: F811
    res = _resource()
    authority = _authority(quorum)
    old = authority.acquire("exec-old")
    target.advance_epoch(res, old.epoch)
    # The executor validated the authorization against the current authority (epoch old.epoch).
    assert fa.executor_accepts(authority, old.epoch)
    # Between validation and execution the authority transfers and the new holder advances the target.
    authority.release(old)
    authority.record_node_fenced("exec-old")  # the former holder is physically stopped and recorded (R-10)
    authority.fence_current()  # the lease record completes before the takeover
    new = authority.acquire("exec-new")
    target.advance_epoch(res, new.epoch)
    # The stale execution reaches the target: refused atomically, nothing written.
    with pytest.raises(ft.StaleEpoch):
        ft.execute(target, resource=res, authorization_id="auth-stale", epoch=old.epoch, key="k", value="stale", payload={"v": "stale"})
    assert target.read(res, "k") is None
    # The new holder's execution is applied once.
    out = ft.execute(target, resource=res, authorization_id="auth-new", epoch=new.epoch, key="k", value="fresh", payload={"v": "fresh"})
    assert out["applied"] and not out["replayed"]
    assert target.read(res, "k") == ("fresh", new.epoch)
    authority.release(new)


def test_a_delayed_request_with_an_old_epoch_is_refused_after_a_later_advance(target):
    res = _resource()
    target.advance_epoch(res, 5)
    target.advance_epoch(res, 9)
    with pytest.raises(ft.StaleEpoch):
        ft.execute(target, resource=res, authorization_id="auth-delayed", epoch=5, key="k", value="late", payload={"v": 1})
    assert target.read(res, "k") is None


def test_replay_of_the_same_authorization_applies_once_and_a_changed_payload_is_refused(target):
    res = _resource()
    target.advance_epoch(res, 3)
    first = ft.execute(target, resource=res, authorization_id="auth-once", epoch=3, key="k", value="one", payload={"v": "one"})
    second = ft.execute(target, resource=res, authorization_id="auth-once", epoch=3, key="k", value="one", payload={"v": "one"})
    assert first["replayed"] is False and second["replayed"] is True
    with pytest.raises(ft.Unfenced):
        ft.execute(target, resource=res, authorization_id="auth-once", epoch=3, key="k", value="other", payload={"v": "other"})
    assert target.read(res, "k") == ("one", 3)


@pytest.mark.parametrize(
    "changes",
    [
        {"resource": "other-resource"},
        {"key": "other-key"},
        {"value": "other-value"},
        {"epoch": 4},
    ],
)
def test_authorization_id_is_bound_to_the_entire_target_request(target, changes):
    resource = _resource()
    target.advance_epoch(resource, 3)
    original = {"resource": resource, "authorization_id": "auth-bound", "epoch": 3, "key": "k", "value": "one", "payload": {"args": [1]}}
    ft.execute(target, **original)
    changed = {**original, **changes}
    with pytest.raises(ft.Unfenced, match="different or unverifiable request"):
        ft.execute(target, **changed)
    assert target.read(resource, "k") == ("one", 3)


def test_old_authorization_cannot_replay_a_record_after_epoch_advances(target):
    resource = _resource()
    target.advance_epoch(resource, 3)
    request = {"resource": resource, "authorization_id": "auth-old", "epoch": 3, "key": "k", "value": "old", "payload": {"v": 1}}
    assert ft.execute(target, **request)["applied"]
    target.advance_epoch(resource, 4)
    with pytest.raises(ft.StaleEpoch):
        ft.execute(target, **request)
    assert target.read(resource, "k") == ("old", 3)


def test_concurrent_writers_at_a_stale_and_a_current_epoch_only_the_current_one_lands(target):
    res = _resource()
    target.advance_epoch(res, 2)
    target.advance_epoch(res, 4)
    results: list = []
    lock = threading.Lock()

    def attempt(i: int, epoch: int) -> None:
        try:
            ft.execute(target, resource=res, authorization_id=f"auth-c{i}", epoch=epoch, key="k", value=f"e{epoch}-{i}", payload={"i": i})
            with lock:
                results.append(("applied", epoch))
        except ft.StaleEpoch:
            with lock:
                results.append(("stale", epoch))

    threads = [threading.Thread(target=attempt, args=(i, 2 if i % 2 == 0 else 4)) for i in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    applied = [e for kind, e in results if kind == "applied"]
    assert applied and all(e == 4 for e in applied), results
    assert len([r for r in results if r[0] == "stale"]) == 5
    assert target.read(res, "k")[1] == 4


def test_concurrent_promotion_advances_monotonically_and_a_lower_epoch_never_wins(target):
    res = _resource()
    barrier = threading.Barrier(6)
    stored: list[int] = []
    lock = threading.Lock()

    def promote(epoch: int) -> None:
        barrier.wait()
        value = target.advance_epoch(res, epoch)
        with lock:
            stored.append(value)

    threads = [threading.Thread(target=promote, args=(e,)) for e in (3, 7, 5, 11, 2, 9)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert max(stored) == 11
    assert target.advance_epoch(res, 4) == 11, "a lower epoch must never lower the accepted epoch"


def test_a_partitioned_target_fails_closed_and_nothing_is_written(target, database):  # noqa: F811
    res = _resource()
    target.advance_epoch(res, 1)
    partitioned = ft.FencedTarget("postgresql://nobody@127.0.0.1:1/none?connect_timeout=2")
    with pytest.raises(ft.TargetUnavailable):
        ft.execute(partitioned, resource=res, authorization_id="auth-partition", epoch=1, key="k", value="x", payload={})
    assert target.read(res, "k") is None


def test_the_retry_after_an_unknown_outcome_applies_at_most_once(target):
    """A TargetUnavailable outcome may have been applied. The retry with the same authorization id returns the recorded result."""
    res = _resource()
    target.advance_epoch(res, 6)
    first = ft.execute(target, resource=res, authorization_id="auth-unknown", epoch=6, key="k", value="v", payload={"v": 1})
    retry = ft.execute(target, resource=res, authorization_id="auth-unknown", epoch=6, key="k", value="v", payload={"v": 1})
    assert first["applied"] and retry["replayed"] is True
    assert target.read(res, "k") == ("v", 6)


def test_an_unsupported_target_is_refused_in_strict_mode(target):
    class ThirdPartyApi:
        capability = ft.UNFENCED_HTTP

        def apply_mutation(self, *args, **kwargs):  # pragma: no cover - must not be reached in strict mode
            raise AssertionError("an unsupported target must not receive a mutation in strict mode")

    with pytest.raises(ft.Unfenced, match="refused in strict mode"):
        ft.execute(ThirdPartyApi(), resource="r", authorization_id="a", epoch=1, key="k", value="v", payload={})


def test_an_unfenced_request_is_refused(target):
    res = _resource()
    with pytest.raises(ft.Unfenced):
        ft.execute(target, resource=res, authorization_id="auth-none", epoch=None, key="k", value="v", payload={})
    with pytest.raises(ft.Unfenced):
        ft.execute(target, resource=res, authorization_id="auth-zero", epoch=0, key="k", value="v", payload={})
    assert target.read(res, "k") is None


def test_a_lost_quorum_stops_the_executor_before_the_target_is_touched(target, quorum):  # noqa: F811

    res = _resource()
    target.advance_epoch(res, 1)
    authority = _authority(quorum)
    lease = authority.acquire("exec-q")
    # Stop two of three members: no quorum. The executor cannot validate, so it must not call the target.
    from test_fencing_etcd_dpv import _cluster, _members_alive

    _cluster("kill", "m1")
    _cluster("kill", "m2")
    assert _members_alive() == 1
    with pytest.raises(fa.AuthorityUnavailable):
        fa.executor_accepts(authority, lease.epoch)
    assert target.read(res, "k") is None
    _cluster("restart", "m1")
    _cluster("restart", "m2")


def test_end_to_end_a_core_signed_authorization_is_refused_by_the_target_after_a_transfer(target, quorum, tmp_path, database):  # noqa: F811
    """A real Core issues an authorization at epoch E1. The authority moves and the new holder advances the target to E2. The old
    authorization is then refused by the target, and the new one is applied once."""
    res = _resource()
    old_core = _start_core(tmp_path, "e2e-old", database, quorum, "e2e-old", migrate=True)
    try:
        status, body = _authorize(old_core)
        assert status == 200, (status, body)
        signed_old = body["execution_authorization"]
        old_epoch = signed_old["payload"]["fencing_epoch"]
        target.advance_epoch(res, old_epoch)
        assert ft.execute(target, resource=res, authorization_id=signed_old["payload"]["authorization_id"], epoch=old_epoch,
                          key="k", value="old", payload=signed_old["payload"])["applied"]
    finally:
        old_core.close()
    _revoke_leader(quorum)
    new_core = _start_core(tmp_path, "e2e-new", database, quorum, "e2e-new")
    try:
        status, body = _authorize(new_core)
        assert status == 200, (status, body)
        signed_new = body["execution_authorization"]
        new_epoch = signed_new["payload"]["fencing_epoch"]
        assert new_epoch > old_epoch
        target.advance_epoch(res, new_epoch)
        # Replaying the authorization of the former holder after the transfer is refused by the target.
        with pytest.raises(ft.StaleEpoch):
            ft.execute(target, resource=res, authorization_id="auth-e2e-replay", epoch=old_epoch, key="k", value="replayed",
                       payload=signed_old["payload"])
        out = ft.execute(target, resource=res, authorization_id=signed_new["payload"]["authorization_id"], epoch=new_epoch,
                         key="k", value="new", payload=signed_new["payload"])
        assert out["applied"] and target.read(res, "k") == ("new", new_epoch)
    finally:
        new_core.close()
