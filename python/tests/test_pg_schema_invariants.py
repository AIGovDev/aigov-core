"""Schema invariants of the PostgreSQL ledger, checked on a real database (scripts/check_pg_schema_invariants.py).

Skipped without AIGOV_TEST_PG_ADMIN_URL. A skipped test is not evidence: the CI job that runs these tests must set the URL.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import check_pg_schema_invariants as schema

ADMIN = os.environ.get("AIGOV_TEST_PG_ADMIN_URL")
pytestmark = pytest.mark.skipif(
    not (ADMIN and shutil.which("psql")),
    reason="needs AIGOV_TEST_PG_ADMIN_URL and psql",
)
SPEC = json.loads(
    (ROOT / "formal" / "refinement" / "schema_invariants.json").read_text(
        encoding="utf-8"
    )
)


def test_shipped_migrations_enforce_every_required_key_and_trigger():
    assert schema.check(ADMIN, ROOT / "rust" / "migrations", SPEC) == []


def test_removing_the_single_use_key_is_detected(tmp_path):
    mig = tmp_path / "migrations"
    shutil.copytree(ROOT / "rust" / "migrations", mig)
    f = mig / "0005_pg_ledger.sql"
    text = f.read_text(encoding="utf-8")
    import re

    mutated, n = re.subn(
        r",\s*\n\s*PRIMARY KEY \(tenant_id, approval_event_id\)", "", text
    )
    assert n == 1
    f.write_text(mutated, encoding="utf-8")
    errors = schema.check(ADMIN, mig, SPEC)
    assert any("approval_consumptions" in e for e in errors), errors


def test_removing_the_append_only_trigger_is_detected(tmp_path):
    mig = tmp_path / "migrations"
    shutil.copytree(ROOT / "rust" / "migrations", mig)
    f = mig / "0005_pg_ledger.sql"
    text = f.read_text(encoding="utf-8")
    mutated = text.replace(
        "CREATE TRIGGER ledger_events_no_update",
        "CREATE TRIGGER ledger_events_no_update_disabled",
        1,
    )
    assert mutated != text
    f.write_text(mutated, encoding="utf-8")
    errors = schema.check(ADMIN, mig, SPEC)
    assert any("ledger_events_no_update" in e for e in errors), errors
