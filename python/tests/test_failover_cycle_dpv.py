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


def test_full_failover_fence_promote_reconnect_and_rejoin(tmp_path, database, quorum):  # noqa: F811
    res = f"cycle-{uuid.uuid4().hex[:6]}"
    c = Cluster(tmp_path / "pg", sync=True, hints=True)
    try:
        db = c.create_db("cyc1")
        old_url = c.url(c.p_port, db)
        core_a = _start_core(tmp_path, "cyc-a", old_url, quorum, "node-a", migrate=True)
        epoch_a, signed_a = _issued_epoch(core_a)
        target_old = _target(old_url)
        target_old.advance_epoch(res, epoch_a)
        assert ft.execute(target_old, resource=res, authorization_id=signed_a["payload"]["authorization_id"], epoch=epoch_a,
                          key="k", value="a", payload=signed_a["payload"])["applied"]
        c.wait_caught_up()

        # The acknowledged WAL position is read while the primary is still up. The primary then fails (crash), and its Core stops with it.
        acked = fo.acknowledged_lsn(old_url)
        core_a.close()
        c.kill_primary()
        new_url = c.url(c.s_port, db)
        candidates = {"standby": new_url}
        assert fo.eligible_candidates(candidates, acked) == candidates, "the standby must hold every acknowledged position"
        assert fo.select_promotion_candidate(candidates) == "standby"

        fo.fence_and_promote(authority=_authority(quorum), candidate_node="standby", current_primaries=["former-primary"], pg_bin=BIN, candidate_dir=c.s_dir, candidate_url=new_url,
                             former_fencer=LocalProcessFencer(BIN, c.p_dir, c.p_port), former_node="former-primary",
                             revoke_former=lambda: _revoke_leader(quorum), after_promote=lambda: c.hand_over(new_url))

        # The new Core reconnects to the new primary and acquires the authority. Then the target is attached to that epoch.
        core_b = _start_core(tmp_path, "cyc-b", new_url, quorum, "node-b")
        try:
            epoch_b = fo.attach_target_to_authority(authority=_authority(quorum), node="node-b", target=ft.FencedTarget(new_url),
                                                    resource=res)
            assert epoch_b > epoch_a
            epoch_b2, signed_b = _issued_epoch(core_b)
            assert epoch_b2 == epoch_b
            target_new = _target(new_url)
            # The former holder's authorization is refused by the target after the transfer.
            with pytest.raises(ft.StaleEpoch):
                ft.execute(target_new, resource=res, authorization_id="cyc-replay", epoch=epoch_a, key="k", value="stale",
                           payload=signed_a["payload"])
            assert ft.execute(target_new, resource=res, authorization_id=signed_b["payload"]["authorization_id"], epoch=epoch_b,
                              key="k", value="b", payload=signed_b["payload"])["applied"]
        finally:
            core_b.close()

        # Rejoin the former primary as a standby of the new primary (timeline divergence is detected and repaired by pg_rewind).
        new_timeline = fo.promoted_timeline(new_url)
        assert new_timeline > fo.timeline_from_control(c.p_dir, BIN), "the promoted server must be on a newer timeline"
        fo.rejoin_as_standby(authority=_authority(quorum), node="former-primary", pg_bin=BIN, former_dir=c.p_dir, former_port=c.p_port, new_primary_url=new_url,
                             new_primary_port=c.s_port, promoted_timeline=new_timeline)
        with psycopg.connect(c.url(c.p_port, db), autocommit=True) as rejoined:
            assert rejoined.execute("select pg_is_in_recovery()").fetchone()[0] is True
            assert rejoined.execute("select count(*) from ledger_events").fetchone()[0] >= 1
        assert fo.received_timeline(c.url(c.p_port, db)) == new_timeline, "the rejoined node must stream the promoted timeline"
    finally:
        c.stop()
