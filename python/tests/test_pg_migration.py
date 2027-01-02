"""Explicit migration of a filesystem ledger into the database ledger (src/bin/migrate_ledger_to_postgres.rs).

Uses synthetic ledgers written by the file-mode Core and by test helpers. No customer data is involved. Requires
AIGOV_TEST_PG_ADMIN_URL and the release binaries. The interrupted-migration test needs the fault-injection build of the tool.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import uuid
from pathlib import Path

import pytest

from test_crash_consistency_core import _append_injected, _drop_sidecars, _records, free_port
from test_pg_multihost_http import (
    ADMIN_URL,
    BIN,
    FAULT_BIN,
    TENANT,
    AGENT_KEY,
    Core,
    _approval,
    _consequential,
    _database_url,
    _inject_event,
    database,  # noqa: F401  (fixture)
)

REPO = Path(__file__).resolve().parents[2]
MIGRATE = Path(os.environ.get("AIGOV_TEST_MIGRATE_BIN", REPO / "rust" / "target" / "release" / "migrate_ledger_to_postgres"))
MIGRATE_FAULT = Path(os.environ.get("AIGOV_TEST_MIGRATE_FAULT_BIN", REPO / "target-fault" / "release" / "migrate_ledger_to_postgres"))

pytestmark = pytest.mark.skipif(not (ADMIN_URL and BIN.exists() and MIGRATE.exists()), reason="needs AIGOV_TEST_PG_ADMIN_URL and release binaries")


def _run_migrate(db_url: str, source: Path, manifest: Path, *, dry_run: bool = False, binary: Path = MIGRATE, env_extra: dict | None = None):
    env = {k: v for k, v in os.environ.items() if k not in ("DATABASE_URL",)}
    env["AIGOV_DATABASE_URL"] = db_url
    env.update(env_extra or {})
    cmd = [str(binary), "--tenant", TENANT, "--source", str(source), "--manifest", str(manifest)]
    if dry_run:
        cmd.append("--dry-run")
    return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=120)


def _db_rows(db_url: str) -> list[tuple]:
    import psycopg

    with psycopg.connect(db_url) as conn:
        return conn.execute(
            "select seq, prev_hash, record_hash, event_json from ledger_events where tenant_id = %s order by seq", (TENANT,)
        ).fetchall()


def _db_consumptions(db_url: str) -> int:
    import psycopg

    with psycopg.connect(db_url) as conn:
        return conn.execute("select count(*) from approval_consumptions where tenant_id = %s", (TENANT,)).fetchone()[0]


def _migrated_schema(db_url: str, tmp: Path) -> None:
    """Apply the schema once, the way an operator does (a service started with AIGOV_AUTO_MIGRATE=1 migrates, then serves)."""
    core = Core(tmp, f"migrate-host-{uuid.uuid4().hex[:6]}", db_url=db_url, migrate=True)
    core.close()


def _filesystem_ledger(tmp: Path) -> tuple[Path, str, str]:
    """A file ledger with one approval and one consequential call, written by the file-mode record format."""
    ledger = tmp / "source"
    ledger.mkdir()
    approval = f"human_approved-{uuid.uuid4().hex}"
    call = f"call-{uuid.uuid4().hex[:8]}"
    _append_injected(ledger, _approval(approval, call))
    _append_injected(ledger, _consequential(f"call-{uuid.uuid4().hex}", call, approval))
    _drop_sidecars(ledger)
    return ledger / f"audit_log__{TENANT}.jsonl", approval, call


def _verify_against_source(db_url: str, source: Path) -> None:
    """Independent check: the database rows must equal the source records, sequence by sequence, hash by hash."""
    src = [json.loads(line) for line in source.read_text().splitlines() if line.strip()]
    rows = _db_rows(db_url)
    assert len(rows) == len(src), (len(rows), len(src))
    prev = "GENESIS"
    for i, ((seq, prev_hash, record_hash, event_json), rec) in enumerate(zip(rows, src), start=1):
        assert seq == i
        assert prev_hash == rec["prev_hash"] == prev
        assert event_json == rec["event_json"], f"record {i} content differs"
        assert record_hash == rec["record_hash"] == hashlib.sha256(f"{prev_hash}\n{event_json}".encode()).hexdigest()
        prev = record_hash


def test_a_filesystem_ledger_migrates_and_the_database_serves_it(tmp_path, database):
    source, approval, call = _filesystem_ledger(tmp_path)
    _migrated_schema(database, tmp_path)
    before = hashlib.sha256(source.read_bytes()).hexdigest()
    manifest = tmp_path / "manifest.json"

    dry = _run_migrate(database, source, tmp_path / "dry.json", dry_run=True)
    assert dry.returncode == 0, dry.stderr
    assert _db_rows(database) == [], "a dry run must not write"

    done = _run_migrate(database, source, manifest)
    assert done.returncode == 0, done.stderr
    doc = json.loads(manifest.read_text())
    assert doc["outcome"] == "imported" and doc["record_count"] == 2 and doc["source_sha256"] == before
    assert "AIGOV_DATABASE_URL" not in manifest.read_text() and "postgres://" not in manifest.read_text(), "the manifest must not carry the database URL"

    _verify_against_source(database, source)
    assert _db_consumptions(database) == 1, "the approval is consumed by the imported call, as it was in the source"
    # The source was never written.
    assert hashlib.sha256(source.read_bytes()).hexdigest() == before

    # A database-mode Core serves the imported history, and the approval stays consumed.
    serving = Core(tmp_path, "serving", db_url=database)
    try:
        status, verify = serving.request("GET", "/verify")
        assert status == 200 and verify.get("ok") is True, verify
        status, body = serving.post(_consequential(f"call-after-{uuid.uuid4().hex}", call, approval))
        assert status == 400 and "approval_already_consumed" in json.dumps(body), (status, body)
    finally:
        serving.close()


def test_a_second_import_of_the_same_ledger_is_a_no_op(tmp_path, database):
    source, _, _ = _filesystem_ledger(tmp_path)
    _migrated_schema(database, tmp_path)
    assert _run_migrate(database, source, tmp_path / "m1.json").returncode == 0
    rows_before = _db_rows(database)
    again = _run_migrate(database, source, tmp_path / "m2.json")
    assert again.returncode == 0, again.stderr
    assert json.loads((tmp_path / "m2.json").read_text())["outcome"] == "already_imported"
    assert _db_rows(database) == rows_before


def test_a_tampered_source_is_refused_and_nothing_is_written(tmp_path, database):
    source, _, _ = _filesystem_ledger(tmp_path)
    _migrated_schema(database, tmp_path)
    lines = source.read_text().splitlines()
    tampered = json.loads(lines[0])
    tampered["event_json"] = tampered["event_json"].replace("ai_system", "ai_systen", 1) if "ai_system" in tampered["event_json"] else tampered["event_json"] + " "
    lines[0] = json.dumps(tampered)
    source.write_text("\n".join(lines) + "\n")
    before = hashlib.sha256(source.read_bytes()).hexdigest()

    r = _run_migrate(database, source, tmp_path / "m.json")
    assert r.returncode == 2 and "refused" in r.stderr, (r.returncode, r.stderr)
    assert _db_rows(database) == []
    assert hashlib.sha256(source.read_bytes()).hexdigest() == before


def test_a_partial_last_record_is_refused(tmp_path, database):
    source, _, _ = _filesystem_ledger(tmp_path)
    _migrated_schema(database, tmp_path)
    with source.open("a") as fh:
        fh.write('{"prev_hash": "abc", "record_hash": "de')  # a torn write at the end of the file
    r = _run_migrate(database, source, tmp_path / "m.json")
    assert r.returncode == 2 and "partial" in r.stderr, (r.returncode, r.stderr)
    assert _db_rows(database) == []


def test_a_source_that_consumed_one_approval_twice_is_refused(tmp_path, database):
    ledger = tmp_path / "source"
    ledger.mkdir()
    approval = f"human_approved-{uuid.uuid4().hex}"
    call = f"call-{uuid.uuid4().hex[:8]}"
    _append_injected(ledger, _approval(approval, call))
    _append_injected(ledger, _consequential(f"call-a-{uuid.uuid4().hex}", call, approval))
    _append_injected(ledger, _consequential(f"call-b-{uuid.uuid4().hex}", call, approval))
    _drop_sidecars(ledger)
    _migrated_schema(database, tmp_path)
    r = _run_migrate(database, ledger / f"audit_log__{TENANT}.jsonl", tmp_path / "m.json")
    assert r.returncode == 2 and "more than one record" in r.stderr, (r.returncode, r.stderr)
    assert _db_rows(database) == []


def test_a_database_holding_a_different_ledger_for_the_tenant_refuses_the_import(tmp_path, database):
    source, _, _ = _filesystem_ledger(tmp_path)
    _migrated_schema(database, tmp_path)
    _inject_event(database, {
        "event_id": f"foreign-{uuid.uuid4().hex}",
        "event_type": "ai_discovery_reported",
        "ts_utc": "2026-11-26T09:00:00Z",
        "actor": "other",
        "system": "other",
        "run_id": "other-run",
        "payload": {},
    })
    before = _db_rows(database)
    r = _run_migrate(database, source, tmp_path / "m.json")
    assert r.returncode == 2 and "different ledger" in r.stderr, (r.returncode, r.stderr)
    assert _db_rows(database) == before, "the existing ledger must be untouched"


@pytest.mark.skipif(not FAULT_BIN.exists() or not MIGRATE_FAULT.exists(), reason="needs the fault-injection build of the migration tool")
def test_an_interrupted_migration_leaves_nothing_behind_and_can_be_rerun(tmp_path, database):
    source, _, _ = _filesystem_ledger(tmp_path)
    _migrated_schema(database, tmp_path)
    before = hashlib.sha256(source.read_bytes()).hexdigest()

    interrupted = _run_migrate(database, source, tmp_path / "m1.json", binary=MIGRATE_FAULT,
                               env_extra={"AIGOV_TEST_MIGRATION_FAIL_AFTER": "1"})
    assert interrupted.returncode == 2 and "injected failure" in interrupted.stderr, interrupted.stderr
    assert _db_rows(database) == [], "a partial import must not be visible"
    assert _db_consumptions(database) == 0
    assert not (tmp_path / "m1.json").exists(), "no manifest for an import that did not commit"

    rerun = _run_migrate(database, source, tmp_path / "m2.json")
    assert rerun.returncode == 0, rerun.stderr
    _verify_against_source(database, source)
    assert hashlib.sha256(source.read_bytes()).hexdigest() == before


def test_rollback_keeps_the_filesystem_ledger_authoritative_and_unchanged(tmp_path, database):
    """Before cutover, rollback is a configuration change. The filesystem ledger the migration read is still there, unchanged, and a
    file-mode Core on that directory serves it."""
    source, _, _ = _filesystem_ledger(tmp_path)
    _migrated_schema(database, tmp_path)
    before = hashlib.sha256(source.read_bytes()).hexdigest()
    assert _run_migrate(database, source, tmp_path / "m.json").returncode == 0

    # The file-mode Core on the same directory: the rollback target. It still anchors its trust manifest in the deployment database
    # (ADR section 8: the anchor is mandatory once authorization is configured), so it is given that database; the ledger is the file.
    rolled_back = Core(source.parent.parent, source.parent.name, anchor_url=database)
    try:
        status, verify = rolled_back.request("GET", "/verify")
        assert status == 200 and verify.get("ok") is True, verify
    finally:
        rolled_back.close()
    assert hashlib.sha256(source.read_bytes()).hexdigest() == before
