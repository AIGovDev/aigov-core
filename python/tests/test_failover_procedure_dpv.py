"""Promotion candidate selection and divergent timeline detection, against a real primary and standby."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from test_pg_failover_dpv import Cluster

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "aigov_py"))
import failover as fo  # noqa: E402

BIN = Path(os.environ.get("DPV_PG_BIN", ""))
pytestmark = pytest.mark.skipif(not (BIN / "pg_controldata").exists(), reason="set DPV_PG_BIN to a PostgreSQL bin directory")


def test_a_tie_between_candidates_refuses_promotion(tmp_path):
    c = Cluster(tmp_path / "pg", sync=True)
    try:
        url = c.url(c.s_port, "postgres")
        with pytest.raises(fo.AmbiguousCandidate):
            fo.select_promotion_candidate({"standby-a": url, "standby-b": url})
    finally:
        c.stop()


def test_the_only_standby_is_selected_and_a_primary_is_refused(tmp_path):
    c = Cluster(tmp_path / "pg", sync=True)
    try:
        assert fo.select_promotion_candidate({"standby": c.url(c.s_port, "postgres")}) == "standby"
        with pytest.raises(RuntimeError, match="not a standby"):
            fo.select_promotion_candidate({"primary": c.url(c.p_port, "postgres")})
    finally:
        c.stop()


def test_a_former_primary_on_an_older_timeline_is_divergent_and_must_be_rebuilt(tmp_path):
    c = Cluster(tmp_path / "pg", sync=True)
    try:
        c.kill_primary()
        c.promote()
        import psycopg

        with psycopg.connect(c.url(c.s_port, "postgres"), autocommit=True) as conn:
            promoted_timeline = conn.execute("select timeline_id from pg_control_checkpoint()").fetchone()[0]
        assert promoted_timeline > fo.timeline_from_control(c.p_dir, BIN)
        assert fo.is_divergent(c.p_dir, promoted_timeline, BIN)
        assert not fo.is_divergent(c.p_dir, fo.timeline_from_control(c.p_dir, BIN), BIN)
    finally:
        c.stop()
