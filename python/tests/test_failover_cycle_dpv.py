"""Executable failover and rejoin, with real PostgreSQL processes, the real etcd quorum, and real Core processes.

Covers: a full failover, fencing, promotion, reconnection, and rejoin; a second failover after the rejoin (repeated cycles); an interrupted
promotion that is resumed; a failed rejoin that leaves the former primary stopped; coordinator loss during promotion; and concurrent
promotion, where exactly one node acquires the authority.
"""

from __future__ import annotations

import os
import sys
import uuid
from pathlib import Path

import psycopg
import pytest

from test_fencing_core_dpv import _authority, _authorize, _revoke_leader, _start_core, quorum  # noqa: F401
from test_fencing_etcd_dpv import _cluster, _members_alive  # noqa: F401
from test_pg_failover_dpv import Cluster
from test_pg_multihost_http import database  # noqa: F401

SCHEMA_SQL = (Path(__file__).resolve().parent / "fixtures" / "fenced_target_schema.sql").read_text()
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python" / "aigov_py"))
import failover as fo  # noqa: E402
from infra_fencing import LocalProcessFencer  # noqa: E402
import fenced_target as ft  # noqa: E402
import fencing_authority as fa  # noqa: E402

BIN = Path(os.environ.get("DPV_PG_BIN", "/opt/homebrew/opt/postgresql@16/bin"))
pytestmark = pytest.mark.skipif(not (BIN / "pg_rewind").exists(), reason="set DPV_PG_BIN to a PostgreSQL 16 bin directory with pg_rewind")


def _target(dsn: str) -> ft.FencedTarget:
    t = ft.FencedTarget(dsn)
    t.install(SCHEMA_SQL)
    return t


def _issued_epoch(core) -> tuple[int, dict]:
    status, body = _authorize(core)
    assert status == 200 and body.get("execution_authorization"), (status, body)
    return body["execution_authorization"]["payload"]["fencing_epoch"], body["execution_authorization"]


