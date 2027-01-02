"""Commit semantics, a mandatory security property (regression for the duplicate-commit finding).

Four states must stay distinct:
- NEW: Core recorded this commit now. Only this may lead to the side effect.
- ALREADY: Core already holds a commit of this authorization (DUPLICATE_EVENT_ID). It grants nothing by itself.
- UNKNOWN: no definitive answer (lost response, unreachable Core). Nothing is claimed; nothing is performed.
- EXECUTED: the external side effect ran, here, once, after a NEW commit by this executor.

At most once: an execution this executor did not itself commit is never performed. Exactly once is not claimed: a side effect that ran and
then lost its receipt is not repeated, and the target must honour execution_key for its own idempotency.
"""

from __future__ import annotations

import copy
import tempfile
from pathlib import Path

import pytest

from aigov_py.trusted.core import CommitKind, CoreClient
from aigov_py.trusted.executor import Executor
from test_trusted_executor_hybrid import ARGS, TOOL, _bundle, _Core, _executor, _store, _tools, TENANT, EXECUTOR
from test_trusted_executor_hybrid import trust_document, utc_now  # noqa: F401  (the trust fixture the executor tests use)
from aigov_py.crypto_trust import load_trust


# ---- Core's answers are classified, and each class has its own meaning ----------------------------------------------------------


class _Answers(CoreClient):
    """A CoreClient whose HTTP answer is fixed, for classification tests."""

    def __init__(self, answer):
        super().__init__("http://127.0.0.1:9", "key", actor="t", system="t")
        self._answer = answer

    def post(self, path, body):  # type: ignore[override]
        if isinstance(self._answer, OSError):
            raise self._answer
        return self._answer


def _event():
    from aigov_py.trusted.core import new_event

    return new_event(TOOL, "run-1", {"authorization": {"payload": {"authorization_id": "auth-1"}}, "approval": {"payload": {}}},
                     event_id="exec-auth-1", actor="t", system="t")


@pytest.mark.parametrize(
    "answer,expected",
    [
        ((200, {"ok": True, "authorized": True}), CommitKind.NEW),
        ((409, {"error": {"code": "DUPLICATE_EVENT_ID", "message": "x"}}), CommitKind.ALREADY),
        ((403, {"error": {"code": "APPROVAL_CONSUMED", "message": "x"}}), CommitKind.REFUSED),
        ((503, {"error": {"code": "CORE_STORE_UNAVAILABLE", "message": "x"}}), CommitKind.UNAVAILABLE),
        (OSError("connection reset"), CommitKind.UNAVAILABLE),
    ],
)
def test_core_answers_are_classified_into_the_four_states(answer, expected):
    kind, _reason = _Answers(answer).commit_outcome(_event())
    assert kind is expected


def test_only_a_new_commit_is_reported_as_recorded_by_the_compatibility_form():
    assert _Answers((200, {"ok": True, "authorized": True})).commit(_event())[0] is True
    assert _Answers((409, {"error": {"code": "DUPLICATE_EVENT_ID"}})).commit(_event())[0] is False


# ---- a duplicate alone never performs ------------------------------------------------------------------------------------------


def test_a_duplicate_confirmed_by_the_record_does_not_perform_on_a_host_that_never_committed():
    # Host B: its own store has no record of this authorization. Core holds the commit (made by host A). Nothing is performed here.
    core, performed = _Core((False, "duplicate_event_id"), recorded=True), []
    with tempfile.TemporaryDirectory() as tmp:
        executor = _executor(Path(tmp), core=core, performed=performed)
        outcome = executor.execute(run_id="run-1", tool=TOOL, arguments=ARGS, signed=_bundle())
        assert not outcome.executed and outcome.reason == "already_committed", outcome
        assert performed == []
        assert len(core.commits) == 1, "the commit was attempted once and answered as a duplicate"
        history = [e["event"] for e in _store(Path(tmp) / "executor.sqlite").events("auth-1")] if (Path(tmp) / "executor.sqlite").exists() else []
        assert "commit_recorded" not in history, "a duplicate is not this executor's own commit"


def test_a_duplicate_is_never_confirmed_from_the_answer_alone():
    for recorded in (False, None):
        core, performed = _Core((False, "duplicate_event_id"), recorded=recorded), []
        with tempfile.TemporaryDirectory() as tmp:
            executor = _executor(Path(tmp), core=core, performed=performed)
            outcome = executor.execute(run_id="run-1", tool=TOOL, arguments=ARGS, signed=_bundle())
        assert not outcome.executed and outcome.reason == "commit_unconfirmed", (recorded, outcome)
        assert performed == [], recorded


def test_a_sequential_retry_after_a_committed_execution_performs_nothing_again():
    core, performed = _Core((True, "committed")), []
    with tempfile.TemporaryDirectory() as tmp:
        executor = _executor(Path(tmp), core=core, performed=performed)
        first = executor.execute(run_id="run-1", tool=TOOL, arguments=ARGS, signed=_bundle())
        assert first.executed
        core.answer = (False, "duplicate_event_id")
        core.recorded = True
        again = executor.execute(run_id="run-1", tool=TOOL, arguments=ARGS, signed=_bundle())
    assert not again.executed and again.reason == "authorization_replayed"
    assert performed == [(TOOL, ARGS)], performed


# ---- lost responses and interruptions ------------------------------------------------------------------------------------------


def test_a_lost_commit_response_performs_nothing_and_recovery_performs_once_only_after_a_new_commit():
    core, performed = _Core((False, "core_unavailable")), []
    with tempfile.TemporaryDirectory() as tmp:
        executor = _executor(Path(tmp), core=core, performed=performed)
        lost = executor.execute(run_id="run-1", tool=TOOL, arguments=ARGS, signed=_bundle())
        assert not lost.executed and performed == []
        core.answer = (True, "committed")
        actions = executor.recover(run_id="run-1")
        assert [a.action for a in actions] == ["resumed_once"], actions
        assert performed == [(TOOL, ARGS)]


def test_an_interruption_after_the_side_effect_started_is_never_repeated_on_recovery():
    # The reservation reached "started" before the interruption: the side effect may have run, so its outcome is unknown. Recovery must
    # not run it again, whatever Core answers.
    core, performed = _Core((True, "committed"), recorded=True), []

    def crash(point: str) -> None:
        if point == "before_side_effect":
            raise KeyboardInterrupt("interrupted after the start, before the side effect")

    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "executor.sqlite"
        trust = load_trust(trust_document(utc_now()))
        interrupted = Executor(core=core, trust=trust, tenant=TENANT, audience=EXECUTOR, store=_store(db), tools=_tools(),
                               performer=lambda t, a, e: performed.append((t, a)) or {"success": True}, fault=crash)
        with pytest.raises(KeyboardInterrupt):
            interrupted.execute(run_id="run-1", tool=TOOL, arguments=ARGS, signed=_bundle())
        assert performed == []
        resumed = Executor(core=core, trust=trust, tenant=TENANT, audience=EXECUTOR, store=_store(db), tools=_tools(),
                           performer=lambda t, a, e: performed.append((t, a)) or {"success": True})
        actions = resumed.recover(run_id="run-1")
    assert performed == [], "a started side effect is never run again"
    assert all(a.action != "resumed_once" for a in actions), actions


def test_an_interruption_before_the_commit_is_not_resumed_on_a_duplicate_from_another_host():
    # The reservation exists here, but this store never recorded a NEW commit. A duplicate answer must not resume the side effect.
    core, performed = _Core((False, "core_unavailable")), []
    with tempfile.TemporaryDirectory() as tmp:
        executor = _executor(Path(tmp), core=core, performed=performed)
        executor.execute(run_id="run-1", tool=TOOL, arguments=ARGS, signed=_bundle())
        core.answer = (False, "duplicate_event_id")
        core.recorded = True
        actions = executor.recover(run_id="run-1")
    assert [a.action for a in actions] == ["not_resumed"], actions
    assert performed == []


def test_concurrent_duplicate_answers_never_cause_a_second_side_effect():
    import threading

    core, performed = _Core((False, "duplicate_event_id"), recorded=True), []
    with tempfile.TemporaryDirectory() as tmp:
        executor = _executor(Path(tmp), core=core, performed=performed)
        bundle = _bundle()
        results = []

        def attempt():
            results.append(executor.execute(run_id="run-1", tool=TOOL, arguments=ARGS, signed=copy.deepcopy(bundle)))

        threads = [threading.Thread(target=attempt) for _ in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    assert not any(r.executed for r in results)
    assert performed == []


# ---- the record read-back is parsed from Core's evidence records (contract 3.6), not assumed -----------------------------------


def _record(event_type: str, auth_id: str, *, as_text: bool = False):
    event = {"event_type": event_type, "event_id": "exec-x", "payload": {"authorization": {"payload": {"authorization_id": auth_id}}}}
    import json as _json

    return {"seq": 1, "record_hash": "ab" * 32, "prev_hash": "0" * 64, "event": _json.dumps(event) if as_text else event}


@pytest.mark.parametrize(
    "status,body,expected",
    [
        (200, {"records": [_record(TOOL, "auth-1")]}, True),
        (200, {"records": [_record(TOOL, "auth-1", as_text=True)]}, True),
        (200, {"records": [_record(TOOL, "auth-other")]}, False),
        (200, {"records": [_record("some_other_tool", "auth-1")]}, False),
        (200, {"records": [{"event": "{not json"}]}, False),
        (200, {"records": [{"event": ["not", "an", "event"]}]}, False),
        (200, {"records": []}, False),
        (404, {"ok": False, "code": "run_not_found"}, False),
        (500, {"ok": False}, None),
        (200, "not a record list", None),
    ],
)
def test_the_record_read_back_is_parsed_from_core_records(status, body, expected):
    client = CoreClient("http://127.0.0.1:9", "key", actor="t", system="t")
    client._get = lambda path: (status, body)  # type: ignore[method-assign]
    assert client.committed_record("run-1", "auth-1", TOOL) is expected


def test_an_unreachable_read_back_is_unknown_not_confirmed():
    client = CoreClient("http://127.0.0.1:9", "key", actor="t", system="t")

    def down(path):
        raise OSError("core down")

    client._get = down  # type: ignore[method-assign]
    assert client.committed_record("run-1", "auth-1", TOOL) is None


def test_a_failure_to_record_the_new_commit_performs_nothing():
    # The commit is NEW at Core, but this executor's history cannot record it: the side effect must not run here.
    core, performed = _Core((True, "committed")), []
    with tempfile.TemporaryDirectory() as tmp:
        executor = _executor(Path(tmp), core=core, performed=performed)

        def broken(**kwargs):
            raise RuntimeError("history unavailable")

        executor._store.record_commit = broken  # type: ignore[method-assign]
        outcome = executor.execute(run_id="run-1", tool=TOOL, arguments=ARGS, signed=_bundle())
    assert not outcome.executed and outcome.reason == "store_unavailable", outcome
    assert performed == [], "nothing is performed without the recorded commit"


@pytest.mark.parametrize(
    "answer,expected",
    [
        ((200, {"ok": True, "authorized": False}), CommitKind.UNAVAILABLE),
        ((200, {"ok": False, "authorized": True}), CommitKind.UNAVAILABLE),
        ((200, {"ok": False, "error": {"code": "DUPLICATE_EVENT_ID"}}), CommitKind.UNAVAILABLE),
        ((409, {"error": {"code": "POLICY_VIOLATION"}}), CommitKind.REFUSED),
    ],
)
def test_a_success_needs_both_flags_and_a_duplicate_needs_its_own_code(answer, expected):
    kind, _reason = _Answers(answer).commit_outcome(_event())
    assert kind is expected


def test_a_refusal_without_a_code_is_named_by_its_http_status():
    kind, reason = _Answers((403, {"message": "no code here"})).commit_outcome(_event())
    assert kind is CommitKind.REFUSED and reason == "http_403", (kind, reason)


def test_the_compatibility_reason_names_a_duplicate_as_a_duplicate():
    assert _Answers((409, {"error": {"code": "DUPLICATE_EVENT_ID"}})).commit(_event()) == (False, "duplicate_event_id")


@pytest.mark.parametrize(
    "code,expected",
    [
        ("DURABILITY_UNVERIFIED", CommitKind.REFUSED),  # Core: "Nothing was recorded"
        ("AUTHORITY_UNCONFIRMED", CommitKind.REFUSED),  # refused before the append
        ("DURABILITY_NOT_CONFIRMED", CommitKind.UNAVAILABLE),  # the commit may be recorded: never a definitive refusal
        ("CORE_STORE_UNAVAILABLE", CommitKind.UNAVAILABLE),
    ],
)
def test_a_503_is_definitive_only_when_core_says_nothing_was_recorded(code, expected):
    kind, _reason = _Answers((503, {"error": {"code": code, "message": "x"}})).commit_outcome(_event())
    assert kind is expected, (code, kind)
