"""Authorization across independently started Core hosts that share one managed PostgreSQL database.

This module does NOT start any process. The operator starts one Core per host (see
docs/operations/multi-host-release-gates.md, section 1) and passes their base URLs here. Without
AIGOV_TEST_EXTERNAL_HOSTS and AIGOV_TEST_EXTERNAL_DB_URL every test is SKIPPED: a skip is not evidence.

Environment:
  AIGOV_TEST_EXTERNAL_HOSTS      comma-separated base URLs of at least two Core hosts, e.g. https://core-a.internal:8443,https://core-b.internal:8443
  AIGOV_TEST_EXTERNAL_DB_URL     the managed PostgreSQL URL used by those hosts (a disposable test database, name must contain "test")
  AIGOV_TEST_EXTERNAL_AGENT_KEY  agent API key configured on the hosts (default: the key used by the local harness)
  AIGOV_TEST_EXTERNAL_APPROVER_KEY, AIGOV_TEST_EXTERNAL_TENANT  (optional, same defaults as the local harness)

Scope: concurrent authorization across hosts, single-use approval across hosts, idempotent retry on another host,
and the ledger/consumption counts read from the shared database. Not covered here: host or network failures,
failover and rejoin, synchronous-standby durability, and disclosure before durability. Those need fault injection
on the separate hosts and are listed as open in the release-gate document.
"""

from __future__ import annotations

import json
import os
import threading
import urllib.error
import urllib.request
import uuid

import pytest

HOSTS = [
    h.strip().rstrip("/")
    for h in os.environ.get("AIGOV_TEST_EXTERNAL_HOSTS", "").split(",")
    if h.strip()
]
DB_URL = os.environ.get("AIGOV_TEST_EXTERNAL_DB_URL", "")
AGENT_KEY = os.environ.get("AIGOV_TEST_EXTERNAL_AGENT_KEY", "pg-agent-key")
TENANT = os.environ.get("AIGOV_TEST_EXTERNAL_TENANT", "t1")
# Each consuming test needs its own recorded approval, because a consumed approval is refused by design.
PAIRS = [
    tuple(p.split(":", 1))
    for p in os.environ.get("AIGOV_TEST_EXTERNAL_PAIRS", "").split(",")
    if ":" in p
]
RUN = os.environ.get("AIGOV_TEST_EXTERNAL_RUN_ID", "run-pg-http")
TOOL = os.environ.get("AIGOV_TEST_EXTERNAL_TOOL", "create_file")
AI_SYSTEM = os.environ.get("AIGOV_TEST_EXTERNAL_AI_SYSTEM", "pg-http-system")

pytestmark = pytest.mark.skipif(
    not (len(HOSTS) >= 2 and DB_URL and "test" in DB_URL.rsplit("/", 1)[-1]),
    reason="needs AIGOV_TEST_EXTERNAL_HOSTS (two or more Core URLs) and AIGOV_TEST_EXTERNAL_DB_URL (a test database)",
)


def _post(base: str, body: dict, key: str = AGENT_KEY) -> tuple[int, dict]:
    data = json.dumps(body).encode()
    req = urllib.request.Request(
        base + "/evidence",
        data=data,
        headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, {"raw": raw.decode(errors="replace")}


def _consequential(event_id: str, call: str, approval: str) -> dict:
    """Same shape as the local harness. The run, tool and AI system must match the recorded human approval."""
    return {
        "event_id": event_id,
        "event_type": "consequential_tool_call",
        "ts_utc": "2026-11-26T10:00:00Z",
        "actor": "agent",
        "system": "pg-http",
        "run_id": RUN,
        "payload": {
            "ai_system_id": AI_SYSTEM,
            "tool_name": TOOL,
            "tool_call_id": call,
            "approval_event_id": approval,
            "args_binding_hash": "a" * 64,
        },
    }


def _authorization(body: dict) -> dict | None:
    return body.get("execution_authorization") if isinstance(body, dict) else None


def _db_scalar(sql: str, params: tuple = ()) -> int:
    import psycopg  # the CI job installs psycopg[binary]

    with psycopg.connect(DB_URL) as conn, conn.cursor() as cur:
        cur.execute(sql, params)
        (value,) = cur.fetchone()
        return int(value)


def test_concurrent_consumption_across_hosts_authorizes_exactly_one():
    if len(PAIRS) < 1:
        pytest.skip(
            "set AIGOV_TEST_EXTERNAL_PAIRS=approval:call (one recorded approval per consuming test)"
        )
    approval, call = PAIRS[0]
    results: list[tuple[int, dict]] = []
    lock = threading.Lock()

    def attempt(i: int) -> None:
        base = HOSTS[i % len(HOSTS)]
        out = _post(
            base, _consequential(f"race-{i}-{uuid.uuid4().hex}", call, approval)
        )
        with lock:
            results.append(out)

    threads = [
        threading.Thread(target=attempt, args=(i,)) for i in range(2 * len(HOSTS))
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    authorized = [r for r in results if _authorization(r[1])]
    assert len(authorized) == 1, results
    assert (
        _db_scalar(
            "SELECT count(*) FROM approval_consumptions WHERE tenant_id = %s AND approval_event_id = %s",
            (TENANT, approval),
        )
        == 1
    )


def test_a_retry_on_another_host_returns_the_same_authorization():
    if len(PAIRS) < 2:
        pytest.skip(
            "set AIGOV_TEST_EXTERNAL_PAIRS with a second approval:call pair for the retry test"
        )
    approval, call = PAIRS[1]
    event = f"retry-{uuid.uuid4().hex}"
    status_a, body_a = _post(HOSTS[0], _consequential(event, call, approval))
    assert status_a == 200 and _authorization(body_a), (status_a, body_a)
    status_b, body_b = _post(HOSTS[1], _consequential(event, call, approval))
    assert status_b == 200 and _authorization(body_b) == _authorization(body_a), (
        status_b,
        body_b,
    )


def test_shared_database_counts_match_disclosed_authorizations():
    """Authorizations stored in the shared database never outnumber the committed consequential events, and no approval is consumed twice."""
    issued = _db_scalar(
        "SELECT count(*) FROM issued_authorizations WHERE tenant_id = %s", (TENANT,)
    )
    records = _db_scalar(
        "SELECT count(*) FROM ledger_events WHERE tenant_id = %s AND event_type = 'consequential_tool_call'",
        (TENANT,),
    )
    assert issued <= records, (issued, records)
    doubled = _db_scalar(
        "SELECT count(*) FROM (SELECT approval_event_id FROM approval_consumptions WHERE tenant_id = %s "
        "GROUP BY approval_event_id HAVING count(*) > 1) d",
        (TENANT,),
    )
    assert doubled == 0
