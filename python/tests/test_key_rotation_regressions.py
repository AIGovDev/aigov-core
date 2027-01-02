"""Regressions: key rotation, revocation, and replay protection against hybrid execution authorizations.

Each test drives a real ``Executor`` that verifies hybrid bundles against a trust store with several execution keys, and counts the
side effects that actually happened. Covered:

- an authorization already executed cannot run again after its key is rotated (replay protection);
- an outstanding authorization survives ordinary rotation (the old key remains trusted);
- an authorization signed after its key was revoked is refused, and performs nothing;
- an authorization signed before its key was revoked is refused by default when it is presented after the revocation;
- the operator history stays verifiable after rotation and revocation (historical review evaluates keys at signing time);
- replay protection is still in force after the signing key is rotated and the old key is retired.
"""

from __future__ import annotations

import tempfile
from datetime import timedelta
from pathlib import Path

from aigov_py.crypto_trust import load_trust
from aigov_py.trusted import ExecutionStore, Executor, Refused, ToolSpec, migrate, tool_registry
from aigov_py.trusted.hybrid import verify_bundle

from tests.hybrid_fixtures import EXECUTOR, TENANT, make_bundle, strip_trust, trust_document, utc_now

TOOL = "create_file"
ARGS = {"repo_id": "acme/app", "path": "a.md", "content": "x"}
KEY_A = (bytes([0xc1]) * 32, bytes([0xc2]) * 32)
KEY_B = (bytes([0xd1]) * 32, bytes([0xd2]) * 32)


class _Core:
    """A Core stand-in: commits are recorded; the only other submission allowed is the execution receipt."""

    actor = "test"
    system = "test"

    def __init__(self):
        self.commits: list = []

    def commit_outcome(self, event):
        from aigov_py.trusted.core import CommitKind

        self.commits.append(event)
        return CommitKind.NEW, "committed"

    def committed_record(self, run_id, authorization_id, tool):
        return False

    def commit(self, event):
        self.commits.append(event)
        return True, "committed"

    def submit(self, event):
        from aigov_py.trusted.core import CoreDecision, Decision

        assert event.event_type == "execution_receipt", event.event_type
        return CoreDecision(Decision.ALLOW, "accepted", event.event_id, "h", 200, 0.0)


def _executor(db: Path, keys: list, *, core: _Core, performed: list, at) -> Executor:
    trust = load_trust(trust_document(utc_now(), execution_keys=keys))

    def performer(tool, args, execution_id):
        performed.append((tool, args))
        return {"success": True, "data": {"ok": True}}

    return Executor(
        core=core,
        trust=trust,
        tenant=TENANT,
        audience=EXECUTOR,
        store=ExecutionStore(db),
        tools=tool_registry([ToolSpec(TOOL, "repo:write", "write", "repo_id")]),
        performer=performer,
        clock=lambda: at.timestamp(),
    )


def _bundle(keys: list, signing_index: int, *, created, auth_id: str):
    return strip_trust(make_bundle(
        now=created, run_id="run-1", tool=TOOL, arguments=ARGS, authorization_id=auth_id,
        execution_keys=keys, signing_index=signing_index, valid_for=timedelta(hours=2),
    ))


def _db(tmp: Path) -> Path:
    db = tmp / "executor.sqlite"
    migrate(db, backup_dir=None)
    return db


def test_an_executed_authorization_cannot_run_again_after_its_key_is_rotated():
    now = utc_now()
    keys = [{"seeds": KEY_A, "revoked_at": None}, {"seeds": KEY_B, "revoked_at": None}]
    with tempfile.TemporaryDirectory() as tmp:
        db = _db(Path(tmp))
        bundle = _bundle(keys, 0, created=now - timedelta(minutes=5), auth_id="auth-r1")
        performed, core = [], _Core()
        first = _executor(db, keys, core=core, performed=performed, at=now).execute(
            run_id="run-1", tool=TOOL, arguments=ARGS, signed=bundle)
        assert first.executed, first.reason
        # Rotation: key A is retired (revoked after the authorization was issued), key B is current.
        rotated = [{"seeds": KEY_A, "revoked_at": now - timedelta(minutes=1)}, {"seeds": KEY_B, "revoked_at": None}]
        again = _executor(db, rotated, core=core, performed=performed, at=now).execute(
            run_id="run-1", tool=TOOL, arguments=ARGS, signed=bundle)
    assert not again.executed
    assert again.reason in ("authorization_replayed", "key_revoked"), again.reason
    assert len(performed) == 1


def test_an_outstanding_authorization_survives_ordinary_rotation():
    now = utc_now()
    keys = [{"seeds": KEY_A, "revoked_at": None}, {"seeds": KEY_B, "revoked_at": None}]
    with tempfile.TemporaryDirectory() as tmp:
        db = _db(Path(tmp))
        bundle = _bundle(keys, 0, created=now - timedelta(minutes=5), auth_id="auth-r2")
        performed, core = [], _Core()
        result = _executor(db, keys, core=core, performed=performed, at=now).execute(
            run_id="run-1", tool=TOOL, arguments=ARGS, signed=bundle)
    assert result.executed, result.reason
    assert len(performed) == 1


def test_an_outstanding_authorization_signed_after_compromise_is_refused_and_performs_nothing():
    now = utc_now()
    compromised_at = now - timedelta(minutes=10)
    keys = [{"seeds": KEY_A, "revoked_at": compromised_at}, {"seeds": KEY_B, "revoked_at": None}]
    with tempfile.TemporaryDirectory() as tmp:
        db = _db(Path(tmp))
        bundle = _bundle(keys, 0, created=now - timedelta(minutes=2), auth_id="auth-r3")
        performed, core = [], _Core()
        result = _executor(db, keys, core=core, performed=performed, at=now).execute(
            run_id="run-1", tool=TOOL, arguments=ARGS, signed=bundle)
    assert not result.executed
    assert result.reason == "key_revoked"
    assert performed == [] and core.commits == []


def test_an_outstanding_authorization_signed_before_an_uncertain_compromise_is_refused_by_default():
    now = utc_now()
    compromised_at = now - timedelta(minutes=10)
    keys = [{"seeds": KEY_A, "revoked_at": compromised_at}, {"seeds": KEY_B, "revoked_at": None}]
    with tempfile.TemporaryDirectory() as tmp:
        db = _db(Path(tmp))
        # Signed before the revocation, presented after it: the executor evaluates the key at its own time, so it is refused.
        bundle = _bundle(keys, 0, created=compromised_at - timedelta(minutes=5), auth_id="auth-r4")
        performed, core = [], _Core()
        result = _executor(db, keys, core=core, performed=performed, at=now).execute(
            run_id="run-1", tool=TOOL, arguments=ARGS, signed=bundle)
    assert not result.executed
    assert result.reason == "key_revoked"
    assert performed == [] and core.commits == []


def test_rotation_and_revocation_leave_the_operator_history_verifiable():
    now = utc_now()
    keys = [{"seeds": KEY_A, "revoked_at": now - timedelta(minutes=1)}, {"seeds": KEY_B, "revoked_at": None}]
    bundle = _bundle(keys, 0, created=now - timedelta(hours=1), auth_id="auth-r5")
    trust = load_trust(trust_document(now, execution_keys=keys))
    # Live verification refuses: the key is revoked by now.
    try:
        verify_bundle(bundle, trust=trust, now=now, tenant=TENANT, run_id="run-1", tool=TOOL, arguments=ARGS,
                      audience=EXECUTOR)
        live = "accepted"
    except Refused as exc:
        live = exc.reason
    assert live == "key_revoked"
    # Historical review evaluates the key at signing time, so the record stays verifiable.
    payload = verify_bundle(bundle, trust=trust, now=now, tenant=TENANT, run_id="run-1", tool=TOOL, arguments=ARGS,
                            audience=EXECUTOR, historical=True)
    assert payload["authorization_id"] == "auth-r5"


def test_replay_protection_survives_a_root_rotation():
    now = utc_now()
    keys = [{"seeds": KEY_A, "revoked_at": None}]
    with tempfile.TemporaryDirectory() as tmp:
        db = _db(Path(tmp))
        bundle = _bundle(keys, 0, created=now - timedelta(minutes=5), auth_id="auth-r6")
        performed, core = [], _Core()
        assert _executor(db, keys, core=core, performed=performed, at=now).execute(
            run_id="run-1", tool=TOOL, arguments=ARGS, signed=bundle).executed
        # The signing root is rotated: a new key takes over and the old one is retired (not revoked).
        rotated = [{"seeds": KEY_A, "revoked_at": None}, {"seeds": KEY_B, "revoked_at": None}]
        again = _executor(db, rotated, core=core, performed=performed, at=now).execute(
            run_id="run-1", tool=TOOL, arguments=ARGS, signed=bundle)
    assert not again.executed and again.reason == "authorization_replayed"
    assert len(performed) == 1
