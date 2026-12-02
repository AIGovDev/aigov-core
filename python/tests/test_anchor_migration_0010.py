"""R-7 migration: an anchor row written before 0010 must read as the legacy state, and 0010 must be safe to apply again.

Runs on a disposable database created through AIGOV_TEST_PG_ADMIN_URL. Skipped (not passed) without that variable.
"""

from __future__ import annotations

import os
import uuid
from pathlib import Path

import pytest

ADMIN = os.environ.get("AIGOV_TEST_PG_ADMIN_URL", "")
MIGRATIONS = Path(__file__).resolve().parents[2] / "rust" / "migrations"
pytestmark = pytest.mark.skipif(not ADMIN, reason="needs AIGOV_TEST_PG_ADMIN_URL")


def test_a_legacy_anchor_row_reads_as_version_zero_and_0010_is_idempotent():
    import psycopg

    from aigov_py.trusted.registry_anchor import AnchorState, PostgresAnchor

    dbname = f"aigov_test_mig_{uuid.uuid4().hex[:10]}"
    with psycopg.connect(ADMIN, autocommit=True) as conn:
        conn.execute(f"CREATE DATABASE {dbname}")
    url = ADMIN.rsplit("/", 1)[0] + "/" + dbname
    try:
        with psycopg.connect(url, autocommit=True) as conn:
            conn.execute((MIGRATIONS / "0004_key_registry_anchor.sql").read_text(encoding="utf-8"))
            conn.execute("INSERT INTO key_registry_anchor (registry_id, seq, head_hash) VALUES ('legacy', 4, 'abc')")
            conn.execute((MIGRATIONS / "0010_key_registry_trust_anchor.sql").read_text(encoding="utf-8"))
            conn.execute((MIGRATIONS / "0010_key_registry_trust_anchor.sql").read_text(encoding="utf-8"))  # idempotent
            row = conn.execute("SELECT seq, head_hash, trust_version, trust_digest FROM key_registry_anchor WHERE registry_id='legacy'").fetchone()
            assert row == (4, "abc", 0, None)
            # The new constraint refuses a digest without a version, and a version without a digest.
            with pytest.raises(psycopg.errors.CheckViolation):
                conn.execute("UPDATE key_registry_anchor SET trust_version = 1 WHERE registry_id = 'legacy'")
            with pytest.raises(psycopg.errors.CheckViolation):
                conn.execute("UPDATE key_registry_anchor SET trust_digest = %s WHERE registry_id = 'legacy'", ("a" * 64,))
        legacy = PostgresAnchor(url, "legacy").current()
        assert legacy == AnchorState(4, "abc", 0, None)
    finally:
        with psycopg.connect(ADMIN, autocommit=True) as conn:
            conn.execute(f"DROP DATABASE IF EXISTS {dbname} WITH (FORCE)")
