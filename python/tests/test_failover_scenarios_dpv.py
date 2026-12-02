"""Failover scenarios with real processes: repeated cycles, an interrupted promotion, a failed rejoin, coordinator loss during
promotion, and concurrent promotion. Each scenario uses its own PostgreSQL cluster and its own etcd quorum (per-invocation resources)."""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

import psycopg
import pytest

from test_failover_cycle_dpv import BIN, _issued_epoch, _target  # noqa: F401
from test_fencing_core_dpv import _authority, _authorize, _revoke_leader, _start_core, quorum  # noqa: F401
from test_fencing_etcd_dpv import _cluster, _members_alive, _wait_quorum
from test_pg_failover_dpv import Cluster
from test_pg_multihost_http import Core, database  # noqa: F401

SCHEMA_SQL = (Path(__file__).resolve().parent / "fixtures" / "fenced_target_schema.sql").read_text()
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python" / "aigov_py"))
import failover as fo  # noqa: E402
from infra_fencing import LocalProcessFencer  # noqa: E402
import fenced_target as ft  # noqa: E402
import fencing_authority as fa  # noqa: E402


def _holder_or(quorum: str, default: str) -> str:
    """The node that holds the authority right now, read before the procedure revokes it. The fence record is keyed by this name: the
    procedure can only complete the lease fence for the node the authority names, so the former node must be that node."""
    current = _authority(quorum).current()
    return current[1] if current is not None else default

pytestmark = pytest.mark.skipif(not (BIN / "pg_rewind").exists(), reason="set DPV_PG_BIN to a PostgreSQL 16 bin directory with pg_rewind")


def _wait_received(standby_url: str, lsn: int, timeout: float = 60.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if fo.received_lsn(standby_url) >= lsn:
                return
        except Exception:
            pass
        time.sleep(0.3)
    raise RuntimeError("the standby did not receive the acknowledged position")


def _timeline(url: str) -> int:
    with psycopg.connect(url, autocommit=True) as c:
        return c.execute("select timeline_id from pg_control_checkpoint()").fetchone()[0]


def test_repeated_failover_cycles_keep_one_writable_authority_each_time(tmp_path, quorum):  # noqa: F811
    """Two complete cycles. Each cycle fences the serving node, promotes the standby, attaches the target to a new epoch, and rejoins
    the former primary. After every cycle exactly one node accepts writes, and earlier epochs are refused by the target."""
    res = f"rep-{uuid.uuid4().hex[:6]}"
    c = Cluster(tmp_path / "pg", sync=False, hints=True)
    try:
        db = c.create_db("rep")
        urls = {"p": c.url(c.p_port, db), "s": c.url(c.s_port, db)}
        _target(urls["p"])  # the target schema replicates to the standby
        dirs = {"p": c.p_dir, "s": c.s_dir}
        ports = {"p": c.p_port, "s": c.s_port}
        serving, standby = "p", "s"
        core = _start_core(tmp_path, "rep-1", urls[serving], quorum, "rep-node-1", migrate=True)
        epochs = []
        cores = [core]
        try:
            epoch0 = _authority(quorum).current()[0]
            epochs.append(epoch0)
            target = _target(urls[serving])
            target.advance_epoch(res, epoch0)
            for cycle in range(2):
                # Make the serving node's history reach the standby before its failure.
                acked = fo.acknowledged_lsn(urls[serving])
                _wait_received(urls[standby], acked)
                # The serving node fails.
                cores[-1].close()
                subprocess.check_call([str(BIN / "pg_ctl"), "stop", "-D", str(dirs[serving]), "-m", "immediate", "-w"], timeout=120)
                former_id = _holder_or(quorum, f"node-{serving}")  # the identity the authority holds, read before it is revoked
                fo.fence_and_promote(authority=_authority(quorum), candidate_node="standby", current_primaries=[former_id], pg_bin=BIN, candidate_dir=dirs[standby], candidate_url=urls[standby],
                                     former_fencer=LocalProcessFencer(BIN, dirs[serving], ports[serving]), former_node=former_id,
                                     revoke_former=lambda: _authority(quorum).revoke_current())
                new_core = _start_core(tmp_path, f"rep-{cycle + 2}", urls[standby], quorum, f"rep-node-{cycle + 2}")
                cores.append(new_core)
                epoch = fo.attach_target_to_authority(authority=_authority(quorum), node=f"rep-node-{cycle + 2}",
                                                      target=ft.FencedTarget(urls[standby]), resource=res)
                assert epoch > epochs[-1], "every cycle moves to a strictly newer epoch"
                epochs.append(epoch)
                # Exactly one node is writable: the new serving node. The old one is fenced and stopped.
                status, body = _authorize(new_core)
                assert status == 200 and body.get("execution_authorization"), (status, body)
                with psycopg.connect(urls[standby], autocommit=True) as c2:
                    assert c2.execute("select pg_is_in_recovery()").fetchone()[0] is False
                # An authorization from an earlier epoch is refused by the target after the transfer.
                earlier = epochs[-2]
                with pytest.raises(ft.StaleEpoch):
                    ft.execute(ft.FencedTarget(urls[standby]), resource=res, authorization_id=f"rep-old-{cycle}-{uuid.uuid4().hex[:6]}",
                               epoch=earlier, key="k", value="old", payload={})
                # Rejoin the former serving node as a standby of the new one, then swap roles for the next cycle.
                new_tl = fo.promoted_timeline(urls[standby])
                fo.rejoin_as_standby(authority=_authority(quorum), node=f"node-{serving}", pg_bin=BIN, former_dir=dirs[serving], former_port=ports[serving], new_primary_url=urls[standby],
                                     new_primary_port=ports[standby], promoted_timeline=new_tl)
                assert fo.received_timeline(urls[serving]) == new_tl, "the rejoined node must stream the new timeline"
                serving, standby = standby, serving
                for old in cores[:-1]:
                    old.close()
                cores = [new_core]
            assert len(set(epochs)) == len(epochs)
        finally:
            for k in cores:
                k.close()
    finally:
        c.stop()


def test_interrupted_promotion_resumes_without_a_second_authority(tmp_path, quorum):  # noqa: F811
    res = f"intr-{uuid.uuid4().hex[:6]}"
    c = Cluster(tmp_path / "pg", sync=False, hints=True)
    try:
        db = c.create_db("intr")
        standby_url = c.url(c.s_port, db)
        primary_url = c.url(c.p_port, db)
        Core(tmp_path, "intr-schema", db_url=primary_url, migrate=True).close()  # the schema is replicated to the standby
        _target(primary_url)
        c.wait_caught_up()
        subprocess.check_call([str(BIN / "pg_ctl"), "stop", "-D", str(c.p_dir), "-m", "immediate", "-w"], timeout=120)
        # The first attempt is interrupted after promotion, before anything else.
        fo.fence_and_promote(authority=_authority(quorum), candidate_node="standby", current_primaries=[_holder_or(quorum, "former-primary")], pg_bin=BIN, candidate_dir=c.s_dir, candidate_url=standby_url,
                             revoke_former=lambda: _authority(quorum).revoke_current(),
                             former_fencer=LocalProcessFencer(BIN, c.p_dir, c.p_port), former_node=_holder_or(quorum, "former-primary"))
        cores_died = _start_core(tmp_path, "intr-dies", standby_url, quorum, "intr-first")
        cores_died.close()  # the interruption: the first serving Core is gone before it attaches the target
        # The resumed run: the procedure runs again, is idempotent, and yields one authority.
        fo.fence_and_promote(authority=_authority(quorum), candidate_node="standby", current_primaries=[_holder_or(quorum, "former-primary")], pg_bin=BIN, candidate_dir=c.s_dir, candidate_url=standby_url,
                             revoke_former=lambda: _authority(quorum).revoke_current(),
                             former_fencer=LocalProcessFencer(BIN, c.p_dir, c.p_port), former_node=_holder_or(quorum, "former-primary"))
        core = _start_core(tmp_path, "intr-resumed", standby_url, quorum, "intr-second")
        try:
            epoch = fo.attach_target_to_authority(authority=_authority(quorum), node="intr-second",
                                                  target=ft.FencedTarget(standby_url), resource=res)
            status, body = _authorize(core)
            assert status == 200 and body["execution_authorization"]["payload"]["fencing_epoch"] == epoch
            assert _authority(quorum).current()[1] == "intr-second"
        finally:
            core.close()
    finally:
        c.stop()


def test_a_failed_rejoin_leaves_the_former_primary_stopped_and_unwritable(tmp_path, quorum):  # noqa: F811
    """Without wal_log_hints the former primary cannot be rewound. Its unreplicated history is made real first: the standby is frozen,
    the primary commits transactions the standby never receives, and then the primary crashes. The standby is promoted, and the rejoin
    must refuse, leaving the old data directory stopped."""
    c = Cluster(tmp_path / "pg", sync=False, hints=False)
    try:
        db = c.create_db("norew")
        primary_url = c.url(c.p_port, db)
        standby_url = c.url(c.s_port, db)
        with psycopg.connect(primary_url, autocommit=True) as conn:
            conn.execute("create table if not exists history (k text)")  # no Core here: the schema is only what this test needs
        c.wait_caught_up()
        with c.freeze_standby():
            with psycopg.connect(primary_url, autocommit=True) as conn:
                for i in range(20):
                    conn.execute("insert into history values (%s)", (f"unreplicated-{i}",))
            c.kill_primary()
        subprocess.check_call([str(BIN / "pg_ctl"), "promote", "-D", str(c.s_dir), "-w"], timeout=120)
        promoted_tl = fo.promoted_timeline(standby_url)
        with pytest.raises(fo.ProcedureRefused, match="pg_rewind failed"):
            fo.rejoin_as_standby(authority=_authority(quorum), node="former-primary", pg_bin=BIN, former_dir=c.p_dir, former_port=c.p_port, new_primary_url=standby_url,
                                 new_primary_port=c.s_port, promoted_timeline=promoted_tl)
        status = subprocess.run([str(BIN / "pg_ctl"), "status", "-D", str(c.p_dir)], capture_output=True, text=True).returncode
        assert status != 0, "the former primary must stay stopped after a failed rejoin"
    finally:
        c.stop()


def test_coordinator_loss_during_promotion_leaves_no_writable_authority(tmp_path, quorum):  # noqa: F811
    res = f"coord-{uuid.uuid4().hex[:6]}"
    c = Cluster(tmp_path / "pg", sync=False, hints=True)
    try:
        db = c.create_db("coord")
        standby_url = c.url(c.s_port, db)
        Core(tmp_path, "coord-schema", db_url=c.url(c.p_port, db), migrate=True).close()
        _target(c.url(c.p_port, db))
        c.wait_caught_up()
        c.kill_primary()
        fo.fence_and_promote(authority=_authority(quorum), candidate_node="standby", current_primaries=[_holder_or(quorum, "former-primary")], pg_bin=BIN, candidate_dir=c.s_dir, candidate_url=standby_url,
                             revoke_former=lambda: _authority(quorum).revoke_current(),
                             former_fencer=LocalProcessFencer(BIN, c.p_dir, c.p_port), former_node=_holder_or(quorum, "former-primary"))
        # The quorum is lost before the authority is taken. The serving Core cannot acquire it and must not serve.
        _cluster("kill", "m1")
        _cluster("kill", "m2")
        assert _members_alive() == 1
        with pytest.raises((RuntimeError, fa.AuthorityUnavailable)):
            _start_core(tmp_path, "coord-blocked", standby_url, quorum, "coord-node")
        with pytest.raises(fa.AuthorityUnavailable):
            fo.attach_target_to_authority(authority=_authority(quorum), node="coord-node", target=ft.FencedTarget(standby_url), resource=res)
        _cluster("restart", "m1")
        _cluster("restart", "m2")
        _wait_quorum()
        # The quorum returns. The procedure resumes and the single authority is taken.
        core = _start_core(tmp_path, "coord-resumed", standby_url, quorum, "coord-node")
        try:
            epoch = fo.attach_target_to_authority(authority=_authority(quorum), node="coord-node", target=ft.FencedTarget(standby_url),
                                                  resource=res)
            assert epoch > 0
        finally:
            core.close()
    finally:
        c.stop()


def test_concurrent_promotion_has_exactly_one_authority(tmp_path, quorum):  # noqa: F811
    authority = _authority(quorum)
    if authority.current() is not None:
        _revoke_leader(quorum)
    results: list = []
    lock = threading.Lock()
    barrier = threading.Barrier(5)

    def attempt(i: int) -> None:
        barrier.wait()
        try:
            lease = _authority(quorum).acquire(f"promoter-{i}")
            with lock:
                results.append(("won", lease))
        except fa.NotLeader:
            with lock:
                results.append(("lost", None))

    threads = [threading.Thread(target=attempt, args=(i,)) for i in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    winners = [r for r in results if r[0] == "won"]
    assert len(winners) == 1, results
    _authority(quorum).release(winners[0][1])
