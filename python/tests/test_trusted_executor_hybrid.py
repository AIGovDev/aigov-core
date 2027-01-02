"""The trusted executor on the hybrid authorization contract: the invariants of the retired Ed25519 suite, on real hybrid bundles.

The executor verifies a hybrid bundle (authorization and approval, both hybrid-signed) against the trust store it is given, and commits
the operation at Core before the side effect. A Core stand-in records every call: a test fails if the executor contacts Core where the
contract says it must not, or performs where it must not. Real Core-backed end-to-end coverage is in ``test_trusted_core_e2e.py``.
"""

from __future__ import annotations

import copy
import tempfile
import threading
from datetime import timedelta
from pathlib import Path

import pytest
from aigov_py.crypto_trust import load_trust
from aigov_py.trusted import ExecutionStore, Executor, Refused, ToolSpec, migrate, tool_registry
from aigov_py.trusted.core import CoreDecision, Decision
from aigov_py.trusted.hybrid import verify_bundle

from tests.hybrid_fixtures import (
    EXECUTOR,
    TENANT,
    make_bundle,
    strip_trust,
    trust_document,
    utc_now,
)

ARGS = {"repo_id": "acme/app", "path": "a.md", "content": "x"}
TOOL = "create_file"


def _store(path: Path) -> ExecutionStore:
    path.parent.mkdir(parents=True, exist_ok=True)
    migrate(path, backup_dir=None)
    return ExecutionStore(path)


class _Core:
    """A Core stand-in. ``commit`` returns the configured answer and records every call. Any call is recorded, so a test can assert
    exactly when the executor contacted Core."""

    actor = "test"
    system = "test"

    def __init__(self, answer=(True, "committed"), recorded=None):
        self.answer = answer
        self.commits: list = []
        # What Core's record read-back (contract 3.6) would show for this authorization: True, False, or None (unreachable).
        self.recorded = recorded

    def commit_outcome(self, event):
        from aigov_py.trusted.core import CommitKind

        self.commits.append(event)
        ok, reason = self.answer
        if ok:
            return CommitKind.NEW, reason
        if reason == "core_unavailable":
            return CommitKind.UNAVAILABLE, reason
        if reason == "duplicate_event_id":
            return CommitKind.ALREADY, reason
        return CommitKind.REFUSED, reason

    def committed_record(self, run_id, authorization_id, tool):
        return self.recorded

    def commit(self, event):
        self.commits.append(event)
        return self.answer

    def status(self, *args, **kwargs):  # pragma: no cover - the status check is retired; must not be reached
        raise AssertionError("the executor asked Core for a status the contract no longer uses")

    def submit(self, event):
        """Only the execution receipt may be submitted after the side effect. Anything else is a test failure."""
        assert event.event_type == "execution_receipt", f"unexpected submission: {event.event_type}"
        self.receipts = getattr(self, "receipts", []) + [event]
        return CoreDecision(Decision.ALLOW, "accepted", event.event_id, "receipt-hash", 200, 0.0)


def _tools():
    return tool_registry([ToolSpec(TOOL, "repo:write", "write", "repo_id")])


def _executor(tmp: Path, *, core, performed: list, clock=None) -> Executor:
    trust = load_trust(trust_document(utc_now()))

    def performer(tool, args, execution_id):
        performed.append((tool, args))
        return {"success": True, "data": {"ok": True}}

    kwargs = {}
    if clock is not None:
        kwargs["clock"] = clock
    return Executor(
        core=core,
        trust=trust,
        tenant=TENANT,
        audience=EXECUTOR,
        store=_store(tmp / "store.sqlite"),
        tools=_tools(),
        performer=performer,
        **kwargs,
    )


def _bundle(**overrides) -> dict:
    now = utc_now()
    args = overrides.pop("arguments", ARGS)
    b = make_bundle(now=now, run_id=overrides.pop("run_id", "run-1"), tool=overrides.pop("tool", TOOL), arguments=args,
                    audience=overrides.pop("audience", EXECUTOR), authorization_id=overrides.pop("authorization_id", "auth-1"))
    return strip_trust(b)


def _verify(bundle, **kw):
    base = dict(trust=load_trust(trust_document(utc_now())), now=utc_now(), tenant=TENANT, run_id="run-1", tool=TOOL,
                arguments=ARGS, audience=EXECUTOR)
    base.update(kw)
    return verify_bundle(bundle, **base)


# --- the verifier, on real signatures ---------------------------------------------------------------------------------------


def test_a_correctly_signed_bundle_verifies_for_its_tenant_run_tool_arguments_and_audience():
    payload = _verify(_bundle())
    assert payload["tool_name"] == TOOL
    assert payload["executor_audience"] == EXECUTOR


def test_a_tampered_authorization_payload_is_refused():
    bundle = _bundle()
    bundle["payload"] = dict(bundle["payload"], tool_name="delete_everything")
    with pytest.raises(Refused):
        _verify(bundle)


def test_an_authorization_signed_under_another_purpose_is_refused():
    bundle = _bundle()
    bundle["envelope"] = dict(bundle["envelope"], purpose="human_approval")
    with pytest.raises(Refused):
        _verify(bundle)


def test_an_unknown_schema_is_refused():
    bundle = _bundle()
    bundle["payload"] = dict(bundle["payload"], schema="other.v1")
    with pytest.raises(Refused):
        _verify(bundle)


def test_the_retired_ed25519_format_is_refused_as_a_downgrade():
    retired = {
        "schema": "aigov.execution_authorization.v1",
        "payload": {"schema": "aigov.execution_authorization.v1", "authorization_id": "auth-old"},
        "signature": "AA==",
    }
    with pytest.raises(Refused) as exc:
        _verify(retired)
    assert exc.value.reason == "downgrade_refused"


def test_a_bundle_without_its_approval_is_refused():
    bundle = _bundle()
    del bundle["approval"]
    with pytest.raises(Refused) as exc:
        _verify(bundle)
    assert exc.value.reason == "approval_required"


# --- the executor refuses before any Core call and before any side effect ---------------------------------------------


def test_the_executor_refuses_before_acting_for_each_binding_mismatch():
    cases = [
        ("tool_not_registered", {}, "unknown_tool", ARGS),
        ("audience_mismatch", {"audience": "someone-else"}, TOOL, ARGS),
        ("authorization_run_mismatch", {"run_id": "other-run"}, TOOL, ARGS),
        ("action_mismatch", {"tool": "other"}, TOOL, ARGS),
        ("argument_mismatch", {}, TOOL, {**ARGS, "content": "changed"}),
    ]
    for expected, overrides, tool, args in cases:
        core, performed = _Core(), []
        with tempfile.TemporaryDirectory() as tmp:
            executor = _executor(Path(tmp), core=core, performed=performed)
            bundle = _bundle(**overrides) if overrides else _bundle()
            outcome = executor.execute(run_id="run-1", tool=tool, arguments=args, signed=bundle)
        assert not outcome.executed, expected
        assert outcome.reason == expected, (outcome.reason, expected)
        assert performed == [], f"{expected}: the side effect must not run"
        assert core.commits == [], f"{expected}: Core must not be asked to commit a refused operation"


def test_an_expired_authorization_is_refused_before_anything_else():
    now = utc_now()
    bundle = strip_trust(make_bundle(now=now - timedelta(hours=2), run_id="run-1", tool=TOOL, arguments=ARGS,
                                     valid_for=timedelta(minutes=1)))
    core, performed = _Core(), []
    with tempfile.TemporaryDirectory() as tmp:
        executor = _executor(Path(tmp), core=core, performed=performed)
        outcome = executor.execute(run_id="run-1", tool=TOOL, arguments=ARGS, signed=bundle)
    assert not outcome.executed
    assert performed == [] and core.commits == []


def test_a_forged_authorization_is_refused_before_anything_else():
    bundle = _bundle()
    bundle["payload"] = dict(bundle["payload"], args_binding_hash="0" * 64)
    core, performed = _Core(), []
    with tempfile.TemporaryDirectory() as tmp:
        executor = _executor(Path(tmp), core=core, performed=performed)
        outcome = executor.execute(run_id="run-1", tool=TOOL, arguments=ARGS, signed=bundle)
    assert not outcome.executed
    assert performed == [] and core.commits == []


def test_the_executor_requires_a_performer_and_the_trust_store():
    with tempfile.TemporaryDirectory() as tmp:
        with pytest.raises(TypeError, match="performer"):
            Executor(core=_Core(), trust=load_trust(trust_document(utc_now())), tenant=TENANT, audience=EXECUTOR,
                     store=_store(Path(tmp) / "s.sqlite"), tools={}, performer=None)
        with pytest.raises(ValueError, match="no fallback"):
            Executor(core=_Core(), trust=None, tenant=TENANT, audience=EXECUTOR,
                     store=_store(Path(tmp) / "t.sqlite"), tools={}, performer=lambda *a: None)


# --- the commit at Core is the authoritative consumption, and it comes before the side effect ------------------------


def test_a_committed_operation_is_performed_once_after_the_commit():
    core, performed = _Core((True, "committed")), []
    with tempfile.TemporaryDirectory() as tmp:
        executor = _executor(Path(tmp), core=core, performed=performed)
        outcome = executor.execute(run_id="run-1", tool=TOOL, arguments=ARGS, signed=_bundle())
    assert outcome.executed, outcome.reason
    assert performed == [(TOOL, ARGS)]
    assert len(core.commits) == 1
    event = core.commits[0]
    assert event.event_type == TOOL  # the authorized tool is the event type; no tool name is added to the digested payload
    assert event.event_id == "exec-auth-1"
    assert event.payload["authorization"]["payload"]["authorization_id"] == "auth-1"
    assert event.payload["approval"]["payload"]["approval_id"] == "ha_req_1"


@pytest.mark.parametrize("reason", ["approval_consumed", "approval_revoked", "approval_not_recorded", "authorization_invalid"])
def test_a_refused_commit_performs_nothing_and_closes_the_reservation(reason):
    core, performed = _Core((False, reason)), []
    with tempfile.TemporaryDirectory() as tmp:
        executor = _executor(Path(tmp), core=core, performed=performed)
        outcome = executor.execute(run_id="run-1", tool=TOOL, arguments=ARGS, signed=_bundle())
        assert not outcome.executed
        assert outcome.reason == reason
        assert performed == []
        # The reservation is closed: the same authorization cannot be executed again.
        again = executor.execute(run_id="run-1", tool=TOOL, arguments=ARGS, signed=_bundle())
    assert not again.executed and again.reason == "authorization_replayed"


def test_an_unreachable_core_performs_nothing_and_leaves_the_operation_for_recovery():
    core, performed = _Core((False, "core_unavailable")), []
    with tempfile.TemporaryDirectory() as tmp:
        executor = _executor(Path(tmp), core=core, performed=performed)
        outcome = executor.execute(run_id="run-1", tool=TOOL, arguments=ARGS, signed=_bundle())
    assert not outcome.executed
    assert outcome.reason == "core_unavailable"
    assert performed == []


def test_concurrent_attempts_with_one_authorization_perform_at_most_once():
    core, performed = _Core((True, "committed")), []
    results = []
    with tempfile.TemporaryDirectory() as tmp:
        executor = _executor(Path(tmp), core=core, performed=performed)
        bundle = _bundle()

        def attempt():
            results.append(executor.execute(run_id="run-1", tool=TOOL, arguments=ARGS, signed=copy.deepcopy(bundle)))

        threads = [threading.Thread(target=attempt) for _ in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    assert sum(1 for r in results if r.executed) == 1
    assert len(performed) == 1
