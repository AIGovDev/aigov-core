"""Tenant-scoped event identifiers (migration 0009).

Before 0009 a global unique index on ledger_events(event_id) let one tenant reserve another tenant's event identifier. These tests
check the corrected contract:

- identical event identifiers in independent tenants are both accepted, concurrently, and each is recorded in its own tenant;
- a same-tenant duplicate is refused when its body differs, and an identical retry returns the stored result;
- a tenant can read nothing of another tenant's record through the duplicate path;
- the global index is gone from the migrated schema.
"""

from __future__ import annotations

import json
import threading
import uuid

import psycopg
import pytest

from test_pg_multihost_http import AGENT_KEY, OTHER_TENANT, OTHER_TENANT_KEY, TENANT, Core, _chain_from_database, database  # noqa: F401


def _event(event_id: str, run: str, payload: dict | None = None) -> dict:
    return {
        "event_id": event_id,
        "event_type": "ai_discovery_reported",
        "ts_utc": "2026-11-29T10:00:00Z",
        "actor": "agent",
        "system": "cross-tenant",
        "run_id": run,
        "payload": payload if payload is not None else {"openai": False},
    }


def test_migrated_schema_has_no_global_event_id_index(tmp_path, database):  # noqa: F811
    Core(tmp_path, "schema", db_url=database, migrate=True).close()
    with psycopg.connect(database) as c:
        names = {r[0] for r in c.execute("select indexname from pg_indexes where tablename = 'ledger_events'").fetchall()}
        assert "ledger_events_event_id_global" not in names, names
        assert c.execute("select count(*) from pg_constraint where conname = 'ledger_events_tenant_id_event_id_key'").fetchone()[0] == 1


def test_identical_event_ids_in_independent_tenants_are_both_accepted_concurrently(tmp_path, database):  # noqa: F811
    host = Core(tmp_path, "xt-host", db_url=database, migrate=True)
    try:
        event_id = f"shared-{uuid.uuid4().hex}"
        out: dict[str, tuple[int, dict]] = {}

        def post(name: str, key: str, run: str) -> None:
            out[name] = host.post(_event(event_id, run), key=key)

        ta = threading.Thread(target=post, args=("a", AGENT_KEY, "run-a"))
        tb = threading.Thread(target=post, args=("b", OTHER_TENANT_KEY, "run-b"))
        threads = [ta, tb]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert out["a"][0] == 200 and out["b"][0] == 200, out
        assert out["a"][1].get("duplicate") in (None, False), out["a"]
        assert out["b"][1].get("duplicate") in (None, False), out["b"]
        assert _chain_from_database(database, TENANT) == 1
        assert _chain_from_database(database, OTHER_TENANT) == 1
    finally:
        host.close()


def test_same_tenant_duplicate_is_refused_when_different_and_idempotent_when_identical(tmp_path, database):  # noqa: F811
    host = Core(tmp_path, "same-host", db_url=database, migrate=True)
    try:
        event_id = f"dup-{uuid.uuid4().hex}"
        status, body = host.post(_event(event_id, "run-1", {"openai": False}), key=AGENT_KEY)
        assert status == 200, (status, body)

        status, body = host.post(_event(event_id, "run-1", {"openai": True}), key=AGENT_KEY)
        assert status == 409 and "DUPLICATE_EVENT_ID" in json.dumps(body), (status, body)

        status, body = host.post(_event(event_id, "run-1", {"openai": False}), key=AGENT_KEY)
        assert status == 200 and body.get("duplicate") is True, (status, body)
        assert _chain_from_database(database, TENANT) == 1
    finally:
        host.close()


def test_a_tenant_gets_nothing_of_another_tenants_record_through_the_duplicate_path(tmp_path, database):  # noqa: F811
    host = Core(tmp_path, "leak-host", db_url=database, migrate=True)
    try:
        event_id = f"leak-{uuid.uuid4().hex}"
        status_b, body_b = host.post(_event(event_id, "run-tenant-b-secret"), key=OTHER_TENANT_KEY)
        assert status_b == 200, (status_b, body_b)
        record_hash_b = body_b.get("record_hash")

        # Tenant A reuses the identifier with a different body. Its own namespace has no such event, so it is accepted; the response
        # must not carry anything from tenant B's record.
        status_a, body_a = host.post(_event(event_id, "run-tenant-a"), key=AGENT_KEY)
        text = json.dumps(body_a)
        assert status_a == 200, (status_a, text)
        for leaked in ("run-tenant-b-secret", "agent:tb", OTHER_TENANT_KEY):
            assert leaked not in text, f"response disclosed {leaked!r}"
        if record_hash_b:
            assert record_hash_b not in text, "response disclosed the other tenant's record hash"
    finally:
        host.close()
