"""Backup and restoration of the database ledger, using the PostgreSQL tools inside the isolated container this test run creates.

The original database is dumped with pg_dump (custom format), restored into a new database, and the restored chain is recomputed
from its rows and compared with the original, record by record. The restored database then serves the Core, which must refuse a
consumed approval exactly as the original did.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from urllib.parse import urlsplit, urlunsplit

import pytest

from test_pg_failure_matrix import ADMIN_URL, _docker, isolated_postgres  # noqa: F401  (fixture)
from test_pg_multihost_http import (
    TENANT,
    Core,
    _authorization,
    _consequential,
    _inject_approval,
)

pytestmark = pytest.mark.skipif(not ADMIN_URL, reason="needs Docker and the isolated container fixture")


def _db(pg_url: str, name: str) -> str:
    parts = urlsplit(pg_url)
    return urlunsplit((parts.scheme, parts.netloc, f"/{name}", parts.query, parts.fragment))


def _rows(db_url: str) -> list[tuple]:
    import psycopg

    with psycopg.connect(db_url) as conn:
        return conn.execute("select seq, prev_hash, record_hash, event_json, event_id from ledger_events where tenant_id = %s order by seq", (TENANT,)).fetchall()


def _state(db_url: str) -> dict:
    import psycopg

    with psycopg.connect(db_url) as conn:
        consumptions = conn.execute("select approval_event_id, consumed_by_seq from approval_consumptions where tenant_id = %s order by 1", (TENANT,)).fetchall()
        issued = conn.execute("select event_id, authorization_json from issued_authorizations where tenant_id = %s order by 1", (TENANT,)).fetchall()
        head = conn.execute("select seq, head_hash from ledger_heads where tenant_id = %s", (TENANT,)).fetchone()
    return {"rows": _rows(db_url), "consumptions": consumptions, "issued": issued, "head": head}


def test_a_pg_dump_restores_the_same_chain_and_the_same_consumption_state(tmp_path, isolated_postgres):  # noqa: F811
    name, pg_url = isolated_postgres
    import psycopg

    original = _db(pg_url, "restore_original")
    with psycopg.connect(pg_url, autocommit=True) as admin:
        admin.execute('create database "restore_original"')
    host = Core(tmp_path, "original-host", db_url=original, migrate=True)
    try:
        approval = f"human_approved-{uuid.uuid4().hex}"
        call = f"call-{uuid.uuid4().hex[:8]}"
        _inject_approval(original, approval, call)
        status, body = host.post(_consequential(f"call-r-{uuid.uuid4().hex}", call, approval))
        assert status == 200 and _authorization(body), (status, body)
        for i in range(3):
            assert host.post({
                "event_id": f"ev-{i}-{uuid.uuid4().hex}", "event_type": "ai_discovery_reported", "ts_utc": "2026-11-29T10:00:00Z",
                "actor": "bench", "system": "restore", "run_id": "run-restore", "payload": {"openai": False},
            })[0] == 200
    finally:
        host.close()
    before = _state(original)
    assert len(before["rows"]) == 5 and len(before["issued"]) == 1

    # Dump inside the container (the same PostgreSQL major version), copy it out, restore into a new database.
    dump_in = f"/tmp/restore-{uuid.uuid4().hex}.dump"
    _docker("exec", name, "pg_dump", "--format=custom", "--file", dump_in, "--username", "postgres", "restore_original")
    local = tmp_path / "aigov.dump"
    _docker("cp", f"{name}:{dump_in}", str(local))
    digest_before_restore = hashlib.sha256(local.read_bytes()).hexdigest()

    with psycopg.connect(pg_url, autocommit=True) as admin:
        admin.execute('create database "restore_target"')
    _docker("cp", str(local), f"{name}:/tmp/restore-target.dump")
    _docker("exec", name, "pg_restore", "--dbname", "restore_target", "--username", "postgres", "/tmp/restore-target.dump")

    restored_url = _db(pg_url, "restore_target")
    restored = _state(restored_url)
    assert restored["rows"] == before["rows"], "the restored records must equal the original records, byte for byte"
    assert restored["consumptions"] == before["consumptions"]
    assert restored["issued"] == before["issued"]
    assert restored["head"] == before["head"]

    # Recompute the chain from the restored rows alone.
    prev = "GENESIS"
    for seq, prev_hash, record_hash, event_json, _eid in restored["rows"]:
        assert prev_hash == prev and record_hash == hashlib.sha256(f"{prev_hash}\n{event_json}".encode()).hexdigest()
        prev = record_hash

    # The restored database serves a Core, and it still refuses the consumed approval.
    served = Core(tmp_path, "restored-host", db_url=restored_url)
    try:
        status, verify = served.request("GET", "/verify")
        assert status == 200 and verify.get("ok") is True, verify
        approval_used = restored["consumptions"][0][0]
        status, reply = served.post(_consequential(f"call-after-restore-{uuid.uuid4().hex}", call, approval_used))
        assert status == 400 and "approval_already_consumed" in json.dumps(reply), (status, reply)
    finally:
        served.close()
    assert digest_before_restore == hashlib.sha256(local.read_bytes()).hexdigest()
