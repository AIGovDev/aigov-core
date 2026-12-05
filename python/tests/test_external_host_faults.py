"""Fault-injection scenarios across separately provisioned Core hosts and etcd members.

Skipped unless AIGOV_TEST_EXTERNAL_DESTRUCTIVE is set. When it is set, the guard must pass or the module fails:
a partial or unsafe configuration is an error, never a skip. Destructive actions reach only the hosts named in
AIGOV_TEST_EXTERNAL_SSH_HOSTS, which the operator provisioned as disposable.

Status of the scenarios: partition, quorum loss, replay and preservation are implemented against the HTTP
interface and the shared ledger tables. Stale-primary rejection, fencing, failover and former-primary rejoin are
NOT implemented here: they fail on purpose, so they can never count as passed.
"""
from __future__ import annotations

import concurrent.futures
import importlib.util
import json
import os
import pathlib
import sys
import time
import urllib.request

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "infra" / "external"))
from evidence import Evidence  # noqa: E402
from faults import Faults  # noqa: E402
from guard import validate  # noqa: E402
from transport import SshTransport  # noqa: E402

DESTRUCTIVE = os.environ.get("AIGOV_TEST_EXTERNAL_DESTRUCTIVE")
pytestmark = pytest.mark.skipif(not DESTRUCTIVE, reason="AIGOV_TEST_EXTERNAL_DESTRUCTIVE not set (no destructive run intended)")

OUT = pathlib.Path(os.environ.get("AIGOV_TEST_EXTERNAL_OUT", ROOT / "artifacts" / "external-faults"))


@pytest.fixture(scope="module")
def cfg():
    return validate(dict(os.environ))  # raises GuardError: fail closed


@pytest.fixture(scope="module")
def evidence():
    return Evidence(OUT / "evidence.jsonl")


@pytest.fixture()
def faults(cfg, evidence):
    f = Faults(SshTransport(cfg, sink=lambda rec: evidence.write("command", **rec)))
    yield f
    errors = f.heal() + f.restart_all()  # always undo, even after a failed assertion
    evidence.write("teardown", errors=errors)
    assert not errors, errors


def _post(base: str, body: dict, key: str) -> tuple[int, dict]:
    req = urllib.request.Request(base + "/evidence", data=json.dumps(body).encode(),
                                 headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, {"raw": raw.decode(errors="replace")}


def _event(run: str, event_id: str, call: str, approval: str) -> dict:
    return {"event_id": event_id, "event_type": "consequential_tool_call", "ts_utc": "2026-12-05T10:00:00Z",
            "actor": "agent", "system": "external-faults", "run_id": run,
            "payload": {"ai_system_id": "external-faults-system", "tool_name": "create_file", "tool_call_id": call,
                        "approval_event_id": approval, "args_binding_hash": "b" * 64}}


def _authorization(body: dict):
    return body.get("execution_authorization") if isinstance(body, dict) else None


def _count(sql: str) -> int:
    import psycopg  # installed by the validation job

    with psycopg.connect(os.environ["AIGOV_TEST_EXTERNAL_DB_URL"]) as conn, conn.cursor() as cur:
        cur.execute(sql)
        return int(cur.fetchone()[0])


def _key() -> str:
    return os.environ["AIGOV_TEST_EXTERNAL_AGENT_KEY"]  # required: no default key on this path


def _pair() -> tuple[str, str]:
    pairs = [p.split(":", 1) for p in os.environ.get("AIGOV_TEST_EXTERNAL_PAIRS", "").split(",") if ":" in p]
    if not pairs:
        pytest.fail("AIGOV_TEST_EXTERNAL_PAIRS=approval:call is required for these scenarios")
    return pairs[0][0], pairs[0][1]


def test_partition_keeps_exactly_one_authorization(cfg, faults, evidence):
    approval, call = _pair()
    run = os.environ.get("AIGOV_TEST_EXTERNAL_RUN_ID", "run-external-faults")
    others = [h.address for h in cfg.hosts if h.name != "core-b"]
    faults.partition("core-b", others)
    evidence.write("fault", kind="partition", target="core-b", peers=others)
    urls = list(cfg.core_urls)
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda i: _post(urls[i % len(urls)], _event(run, f"ev-part-{i}", call, approval), _key()), range(4)))
    granted = [r for r in results if _authorization(r[1])]
    evidence.write("result", scenario="partition", granted=len(granted), statuses=[r[0] for r in results])
    assert len(granted) == 1, f"exactly one authorization expected, got {len(granted)}"
    assert faults.heal() == []


def test_quorum_loss_refuses_new_authorization_and_recovers(cfg, faults, evidence):
    approval, call = _pair()
    run = os.environ.get("AIGOV_TEST_EXTERNAL_RUN_ID", "run-external-faults")
    faults.stop_etcd("core-b", "m2")
    faults.stop_etcd("etcd-c", "m3")
    evidence.write("fault", kind="quorum-loss", stopped=["m2@core-b", "m3@etcd-c"])
    status, body = _post(cfg.core_urls[0], _event(run, "ev-quorum-refused", call, approval), _key())
    evidence.write("result", scenario="quorum-loss-refused", status=status)
    assert _authorization(body) is None, "a new authorization must be refused without etcd quorum"
    assert faults.restart_all() == []
    deadline = time.time() + 90
    while time.time() < deadline:
        status, body = _post(cfg.core_urls[0], _event(run, "ev-quorum-recovered", call, approval), _key())
        if _authorization(body):
            break
        time.sleep(5)
    evidence.write("result", scenario="quorum-recovered", status=status)
    assert _authorization(body) is not None, "authorization must resume once quorum is restored"


def test_replayed_call_on_another_host_returns_the_same_authorization(cfg, evidence):
    approval, call = _pair()
    run = os.environ.get("AIGOV_TEST_EXTERNAL_RUN_ID", "run-external-faults")
    event = _event(run, "ev-replay-1", call, approval)
    s1, b1 = _post(cfg.core_urls[0], event, _key())
    s2, b2 = _post(cfg.core_urls[-1], event, _key())
    evidence.write("result", scenario="replay", first=s1, second=s2)
    assert _authorization(b1) is not None
    assert _authorization(b1) == _authorization(b2), "the replay must return the recorded authorization"


def test_acknowledged_rows_survive_the_fault_cycle(cfg, faults, evidence):
    before = {"ledger_events": _count("SELECT count(*) FROM ledger_events"),
              "issued_authorizations": _count("SELECT count(*) FROM issued_authorizations")}
    faults.partition("core-a", [h.address for h in cfg.hosts if h.name != "core-a"])
    assert faults.heal() == []
    after = {"ledger_events": _count("SELECT count(*) FROM ledger_events"),
             "issued_authorizations": _count("SELECT count(*) FROM issued_authorizations")}
    evidence.write("result", scenario="preservation", before=before, after=after)
    assert after["ledger_events"] >= before["ledger_events"]
    assert after["issued_authorizations"] >= before["issued_authorizations"]


def test_stale_primary_is_rejected_after_fencing():
    pytest.fail("NOT IMPLEMENTED: stale-primary rejection across hosts (aigov_py.fencing_authority on separate hosts)")


def test_fencing_failover_and_former_primary_rejoin():
    pytest.fail("NOT IMPLEMENTED: failover and rejoin on separate hosts need PostgreSQL data directories on two hosts "
                "and remote orchestration of aigov_py.failover; not run, not counted")
