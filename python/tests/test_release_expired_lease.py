"""release() of a lease that already expired is a release (T02); every other refusal still raises (fail closed).

The quorum-free unit tests here replace the transport, so they run without etcd.
"""

from __future__ import annotations

import pytest

from aigov_py import fencing_authority as fa


def _lease() -> fa.Lease:
    return fa.Lease(node="n1", epoch=3, lease_id="42", key="/aigov/c/leader")


def _authority(monkeypatch, *, error: str | None) -> tuple[fa.Authority, list[tuple[str, dict]]]:
    calls: list[tuple[str, dict]] = []
    a = fa.Authority(["http://127.0.0.1:1"], cluster="unit", ttl_seconds=5, timeout=0.1)

    def fake_post(path: str, body: dict) -> dict:
        calls.append((path, body))
        if error is not None:
            raise fa.AuthorityUnavailable(f"no quorum answer for {path}: {error}")
        return {}

    monkeypatch.setattr(a, "_post", fake_post)
    return a, calls


def test_release_of_an_expired_lease_succeeds(monkeypatch):
    a, calls = _authority(monkeypatch, error='HTTP 404 {"code":5, "message":"etcdserver: requested lease not found"}')
    a.release(_lease())  # must not raise: the lease is gone, which is what a release means
    assert calls == [("/v3/lease/revoke", {"ID": "42"})]


def test_release_raises_when_the_quorum_cannot_answer(monkeypatch):
    a, _ = _authority(monkeypatch, error="HTTP 503 etcdserver: no leader")
    with pytest.raises(fa.AuthorityUnavailable):
        a.release(_lease())


def test_release_raises_on_any_other_refusal(monkeypatch):
    a, _ = _authority(monkeypatch, error="HTTP 500 internal")
    with pytest.raises(fa.AuthorityUnavailable):
        a.release(_lease())


def test_release_succeeds_on_a_live_lease(monkeypatch):
    a, calls = _authority(monkeypatch, error=None)
    a.release(_lease())
    assert len(calls) == 1
