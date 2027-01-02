"""The executor's fencing rule (I5, I6, hybrid contract): an authorization's epoch must be the current authority epoch, read from the
quorum by the executor itself. Any failure to read the quorum refuses. Without fencing, an epoch is refused, because it cannot be
confirmed. Pure: a stub authority stands in for etcd; the etcd-backed behaviour is tested by the fencing suites."""

from __future__ import annotations

import pytest

from aigov_py.fencing_authority import AuthorityUnavailable
from aigov_py.trusted.authorization import Refused
from aigov_py.trusted.executor import Executor


class StubAuthority:
    def __init__(self, answer=None, error: Exception | None = None) -> None:
        self.answer = answer
        self.error = error

    def current(self):
        if self.error is not None:
            raise self.error
        return self.answer


def _executor(fencing) -> Executor:
    return Executor(
        core=None,
        trust=object(),
        tenant="t1",
        audience="executor-a",
        store=None,
        tools={},
        performer=lambda *a, **k: None,
        fencing=fencing,
    )


def _refusal(executor: Executor, payload: dict) -> str:
    with pytest.raises(Refused) as exc:
        executor._check_epoch(payload)
    return exc.value.reason


def test_the_current_epoch_is_accepted():
    executor = _executor(StubAuthority(answer=(7, "core-a")))
    executor._check_epoch({"fencing_epoch": 7})


def test_a_stale_epoch_is_refused_after_a_transfer():
    executor = _executor(StubAuthority(answer=(8, "core-b")))
    assert _refusal(executor, {"fencing_epoch": 7}) == "fencing_epoch_stale"


def test_with_fencing_an_authorization_without_an_epoch_is_refused():
    executor = _executor(StubAuthority(answer=(7, "core-a")))
    assert _refusal(executor, {}) == "fencing_epoch_missing"


def test_a_malformed_epoch_is_refused():
    executor = _executor(StubAuthority(answer=(7, "core-a")))
    assert _refusal(executor, {"fencing_epoch": True}) == "fencing_epoch_invalid"
    assert _refusal(executor, {"fencing_epoch": "7"}) == "fencing_epoch_invalid"


def test_no_authority_refuses():
    executor = _executor(StubAuthority(answer=None))
    assert _refusal(executor, {"fencing_epoch": 7}) == "fencing_no_authority"


def test_a_quorum_that_cannot_answer_refuses_and_never_passes():
    executor = _executor(StubAuthority(error=AuthorityUnavailable("quorum down")))
    assert _refusal(executor, {"fencing_epoch": 7}) == "authority_unavailable"


def test_without_fencing_an_epoch_cannot_be_confirmed_and_is_refused():
    executor = _executor(None)
    assert _refusal(executor, {"fencing_epoch": 7}) == "fencing_unconfigured"


def test_without_fencing_a_historical_authorization_is_unaffected():
    executor = _executor(None)
    executor._check_epoch({})
