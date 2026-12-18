"""Negative controls for the single-host (filesystem) model, run as separate Core processes with separate ledger directories.

They document the limits that motivate the database-authoritative model (docs/architecture/multi-host-core.md):

- NC-1: an approval recorded on host A is not visible on host B. A consequential call routed to B is refused (fail closed).
  This is an availability limit, not a safety defect.
- NC-2: copying a ledger file to another host lets the same approval be consumed on both hosts. This is a safety defect of the
  file-replication pattern, and the reason a shared, transactional store is required for multi-host operation.

Each control asserts what happens in the current model. A failure means the behaviour changed, and the evidence must be re-read.
"""

from __future__ import annotations

import json
import shutil
import tempfile
import uuid
from pathlib import Path

import pytest  # noqa: F401

from test_crash_consistency_core import (
    BIN,
    _append_injected,
    _approval,
    _consequential,
    _drop_sidecars,
    _records,
    free_port,
    Core,
)

pytestmark = pytest.mark.skipif(not BIN.exists(), reason=f"fault-injection Core binary not built: {BIN}")


def _fresh_ledger(d: Path, name: str) -> Path:
    p = d / name
    p.mkdir()
    return p


def test_nc1_an_approval_on_host_a_is_refused_on_host_b(tmp_path):
    approval = f"human_approved-{uuid.uuid4().hex}"
    call = f"call-{uuid.uuid4().hex[:8]}"
    ledger_a = _fresh_ledger(tmp_path, "host-a")
    ledger_b = _fresh_ledger(tmp_path, "host-b")
    _append_injected(ledger_a, _approval(approval, call))
    _drop_sidecars(ledger_a)

    a = Core(ledger_a, free_port(), None)
    try:
        status_a, body_a = a.post(_consequential(f"call-{uuid.uuid4().hex}", call, approval))
        assert status_a == 200 and body_a.get("execution_authorization"), (status_a, body_a)
    finally:
        a.close()

    b = Core(ledger_b, free_port(), None)
    try:
        status_b, body_b = b.post(_consequential(f"call-{uuid.uuid4().hex}", call, approval))
    finally:
        b.close()
    assert status_b == 400 and "approval_not_found" in json.dumps(body_b), (status_b, body_b)
    assert not body_b.get("execution_authorization")


def test_nc2_a_ledger_copied_to_another_host_lets_one_approval_authorize_twice(tmp_path):
    approval = f"human_approved-{uuid.uuid4().hex}"
    call = f"call-{uuid.uuid4().hex[:8]}"
    ledger_a = _fresh_ledger(tmp_path, "host-a")
    _append_injected(ledger_a, _approval(approval, call))
    _drop_sidecars(ledger_a)
    # The replication step: the file is copied before either host consumes the approval.
    ledger_b = _fresh_ledger(tmp_path, "host-b")
    shutil.copy(ledger_a / "audit_log__t1.jsonl", ledger_b / "audit_log__t1.jsonl")

    authorized = []
    for name, ledger in (("a", ledger_a), ("b", ledger_b)):
        core = Core(ledger, free_port(), None)
        try:
            status, body = core.post(_consequential(f"call-{name}-{uuid.uuid4().hex}", call, approval))
            if status == 200 and body.get("execution_authorization"):
                authorized.append(name)
        finally:
            core.close()
    # The defect: two authorizations for one approval, one per host. Each host's ledger holds one consumption.
    assert authorized == ["a", "b"], f"the file-copy model authorized {authorized}"
    recs_a = [r for r in _records(ledger_a) if "consequential_tool_call" in r["event_json"]]
    recs_b = [r for r in _records(ledger_b) if "consequential_tool_call" in r["event_json"]]
    assert len(recs_a) == 1 and len(recs_b) == 1
