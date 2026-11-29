"""Cross-tenant event_id collisions: the refusal must not disclose the other tenant's record.

The database schema allows an event_id per tenant (UNIQUE (tenant_id, event_id)), but the append path looks duplicates up across
all tenants (pg_ledger.rs, "Duplicate event ids, in any tenant"). That is a deliberate design choice recorded in the consolidated
report. The security property tested here is that the refusal to the second tenant discloses nothing about the first tenant's
record. The availability consequence (a tenant can claim another tenant's event_id first) is a design decision for the owner and
is not asserted as a defect here.
"""

from __future__ import annotations

import json
import uuid

from test_pg_multihost_http import AGENT_KEY, OTHER_TENANT_KEY, Core, database  # noqa: F401


def _event(event_id: str, run: str) -> dict:
    return {
        "event_id": event_id,
        "event_type": "ai_discovery_reported",
        "ts_utc": "2026-11-29T10:00:00Z",
        "actor": "agent",
        "system": "cross-tenant",
        "run_id": run,
        "payload": {"openai": False},
    }


def test_a_refused_cross_tenant_event_id_discloses_nothing_about_the_other_tenants_record(tmp_path, database):  # noqa: F811
    host = Core(tmp_path, "xt-host", db_url=database, migrate=True)
    try:
        event_id = f"xt-{uuid.uuid4().hex}"
        status_b, body_b = host.post(_event(event_id, "run-tenant-b-secret"), key=OTHER_TENANT_KEY)
        assert status_b == 200, (status_b, body_b)
        record_hash_b = body_b.get("record_hash")

        status_a, body_a = host.post(_event(event_id, "run-tenant-a"), key=AGENT_KEY)
        text = json.dumps(body_a)
        assert status_a == 409 and "DUPLICATE_EVENT_ID" in text, (status_a, text)
        for leaked in ("run-tenant-b-secret", "pg-tenant-b", "agent:tb", OTHER_TENANT_KEY):
            assert leaked not in text, f"refusal disclosed {leaked!r}"
        if record_hash_b:
            assert record_hash_b not in text, "refusal disclosed the other tenant's record hash"
    finally:
        host.close()
