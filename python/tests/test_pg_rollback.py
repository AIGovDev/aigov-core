"""Rollback safety for the filesystem-to-database migration.

Rollback before any database-mode write is retirement: the database copy is verified to equal the source, a fence is recorded, and the
database stops serving the tenant (writes return 423). The filesystem ledger, untouched, continues. Rollback after a database-mode write
is refused: the reverse migration would lose or fork evidence, so the recovery is a backup. A write racing a retirement is either recorded
before the retirement (which then refuses) or refused by the fence. Nothing is deleted from the database in any case.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import threading
import uuid
from pathlib import Path

import pytest

from test_pg_migration import MIGRATE, _db_rows, _filesystem_ledger, _migrated_schema
from test_pg_multihost_http import ADMIN_URL, Core, TENANT, database  # noqa: F401
from test_pg_failure_matrix import _docker  # noqa: F401

pytestmark = pytest.mark.skipif(not (ADMIN_URL and MIGRATE.exists()), reason="needs AIGOV_TEST_PG_ADMIN_URL and the migration tool")


def _run(db_url: str, source: Path, manifest: Path, *, retire: bool = False, dry_run: bool = False) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if k != "DATABASE_URL"}
    env["AIGOV_DATABASE_URL"] = db_url
    cmd = [str(MIGRATE), "--tenant", TENANT, "--source", str(source), "--manifest", str(manifest)]
    if retire:
        cmd.append("--retire")
    if dry_run:
        cmd.append("--dry-run")
    return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=120)


def _event(i: int) -> dict:
    return {
        "event_id": f"rb-{i}-{uuid.uuid4().hex}", "event_type": "ai_discovery_reported", "ts_utc": "2026-11-29T10:00:00Z",
        "actor": "rollback", "system": "rollback", "run_id": "run-rollback", "payload": {"openai": False},
    }


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_rollback_before_database_writes_retires_the_database_and_the_filesystem_continues(tmp_path, database):  # noqa: F811
    source, _, _ = _filesystem_ledger(tmp_path)
    _migrated_schema(database, tmp_path)
    assert _run(database, source, tmp_path / "import.json").returncode == 0
    rows_before = _db_rows(database)
    source_before = _sha(source)

    retired = _run(database, source, tmp_path / "retire.json", retire=True)
    assert retired.returncode == 0 and json.loads((tmp_path / "retire.json").read_text())["outcome"] == "retired", retired.stderr

    # The database no longer serves the tenant, and keeps its rows.
    db_host = Core(tmp_path, "retired-db-host", db_url=database)
    try:
        status, body = db_host.post(_event(0))
        assert status == 423 and "LEDGER_TENANT_RETIRED" in json.dumps(body), (status, body)
    finally:
        db_host.close()
    assert _db_rows(database) == rows_before, "retirement must not delete or change evidence"

    # The filesystem host serves the tenant from the untouched source ledger and keeps writing.
    assert _sha(source) == source_before, "the source was not modified by the retirement"
    fs_host = Core(source.parent.parent, source.parent.name, anchor_url=database)
    try:
        status, verify = fs_host.request("GET", "/verify")
        assert status == 200 and verify.get("ok") is True, verify
        status, _ = fs_host.post(_event(1))
        assert status == 200
    finally:
        fs_host.close()

    # A re-migration of a retired tenant is refused, and a second retirement changes nothing.
    again = _run(database, source, tmp_path / "again.json")
    assert again.returncode == 2 and "retired" in again.stderr, again.stderr
    second = _run(database, source, tmp_path / "second.json", retire=True)
    assert second.returncode == 0 and json.loads((tmp_path / "second.json").read_text())["outcome"] == "already_retired"


def test_rollback_after_a_database_write_is_refused_and_the_database_keeps_serving(tmp_path, database):  # noqa: F811
    source, _, _ = _filesystem_ledger(tmp_path)
    _migrated_schema(database, tmp_path)
    assert _run(database, source, tmp_path / "import.json").returncode == 0
    host = Core(tmp_path, "served-db-host", db_url=database)
    try:
        status, body = host.post(_event(2))
        assert status == 200, (status, body)
    finally:
        host.close()
    rows = _db_rows(database)

    refused = _run(database, source, tmp_path / "retire.json", retire=True)
    assert refused.returncode == 2 and "database-mode writes exist" in refused.stderr, refused.stderr
    assert _db_rows(database) == rows
    served = Core(tmp_path, "still-served", db_url=database)
    try:
        status, body = served.post(_event(3))
        assert status == 200, (status, body)
    finally:
        served.close()


def test_a_write_racing_a_retirement_is_either_recorded_first_or_refused(tmp_path, database):  # noqa: F811
    """Writes and a retirement run at the same time. The two possible outcomes are the only ones allowed:
    - the retirement is refused because a write landed first: every write was recorded, and no fence exists;
    - the retirement succeeds first: no write was recorded after it, and every later write is refused with 423."""
    source, _, _ = _filesystem_ledger(tmp_path)
    _migrated_schema(database, tmp_path)
    assert _run(database, source, tmp_path / "import.json").returncode == 0
    base_rows = len(_db_rows(database))
    host = Core(tmp_path, "racing-host", db_url=database)
    try:
        results: list[int] = []
        lock = threading.Lock()
        started = threading.Event()

        def writer(k: int) -> None:
            for i in range(25):
                started.set()
                try:
                    status, _ = host.post(_event(1000 + k * 100 + i))
                except OSError:
                    status = 0
                with lock:
                    results.append(status)

        threads = [threading.Thread(target=writer, args=(k,)) for k in range(4)]
        for t in threads:
            t.start()
        started.wait(timeout=30)
        retire = _run(database, source, tmp_path / "race.json", retire=True)
        for t in threads:
            t.join()

        accepted = results.count(200)
        rows = len(_db_rows(database))
        if retire.returncode == 0:
            assert accepted == 0 or accepted == len(results) - results.count(423), results
            assert rows == base_rows, "a retired tenant must receive no record after the retirement"
            assert all(r in (423, 0) for r in results if r != 200), set(results)
        else:
            assert retire.returncode == 2 and "database-mode writes exist" in retire.stderr, retire.stderr
            assert all(r == 200 for r in results), set(results)
            assert rows == base_rows + accepted
    finally:
        host.close()
