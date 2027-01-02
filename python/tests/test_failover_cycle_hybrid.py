"""Failover cycles over the hybrid lifecycle (migrated from test_failover_cycle_dpv.py and test_failover_scenarios_dpv.py; mapping in
hybrid_migrations.json). Each cycle fences the serving node, promotes the standby, attaches the target to a new epoch and rejoins the former
primary. The authorization issued at each epoch is the hybrid authorization, and its epoch must be the current authority epoch. The
fenced target's own epoch check is a separate component and keeps its original assertions. Requires DPV_PG_BIN, etcd and PostgreSQL.
"""

from __future__ import annotations

import subprocess
import uuid

import psycopg
import pytest

from _hybrid_replication import HybridReplication
from test_failover_cycle_dpv import BIN, _target  # noqa: F401
from test_failover_scenarios_dpv import _holder_or, _wait_received  # noqa: F401
from test_fencing_core_dpv import ENDPOINTS, _authority, _fencing_env, _revoke_leader, quorum  # noqa: F401
from test_fencing_etcd_dpv import _wait_quorum
from test_pg_multihost_http import ADMIN_URL  # noqa: F401
from infra_fencing import LocalProcessFencer  # noqa: E402
import failover as fo  # noqa: E402
import fenced_target as ft  # noqa: E402
import fencing_authority as fa  # noqa: E402
from test_fencing_core_dpv import ENDPOINTS  # noqa: F401

pytestmark = pytest.mark.skipif(not (BIN / "pg_ctl").exists() or not ADMIN_URL, reason="set DPV_PG_BIN and AIGOV_TEST_PG_ADMIN_URL")


def _start(rep: HybridReplication, name: str, url: str, quorum_name: str, node: str, *, migrate: bool = False):
    """A hybrid Core of the shared deployment on ``url``, fenced by the cluster as ``node``."""
    fa.Authority(ENDPOINTS, cluster=quorum_name).initialize()  # the fence record exists before any Core acquires it (R-10); idempotent
    env = {"AIGOV_DATABASE_URL": url, "AIGOV_AUTO_MIGRATE": "1" if migrate else None, **_fencing_env(quorum_name, node)}
    return rep.core(name, durability="single_node", extra_env=env)


def _issue(rep: HybridReplication, core, tag: str):
    """An approval recorded on the serving node, and the hybrid authorization for it: (auth, approval, promotion)."""
    promo, approval = rep.approve(core, tag)
    status, auth = rep.authorize(core, promo, approval)
    assert status == 200, auth
    return auth, approval, promo


def test_full_failover_fence_promote_reconnect_and_rejoin(tmp_path, quorum):  # noqa: F811
    res = f"cycle-{uuid.uuid4().hex[:6]}"
    rep = HybridReplication(tmp_path, sync=True, hints=True)
    try:
        c = rep.cluster
        old_url = rep.database
        core_a = _start(rep, "cyc-a", old_url, quorum, "node-a", migrate=True)
        auth_a, _appr_a, _promo_a = _issue(rep, core_a, "cyc-a")
        epoch_a = auth_a["payload"]["fencing_epoch"]
        target_old = _target(old_url)
        target_old.advance_epoch(res, epoch_a)
        assert ft.execute(target_old, resource=res, authorization_id=auth_a["payload"]["authorization_id"], epoch=epoch_a,
                          key="k", value="a", payload=auth_a["payload"])["applied"]
        c.wait_caught_up()

        acked = fo.acknowledged_lsn(old_url)
        core_a.kill()
        c.kill_primary()
        new_url = rep.standby_database
        candidates = {"standby": new_url}
        assert fo.eligible_candidates(candidates, acked) == candidates, "the standby must hold every acknowledged position"
        assert fo.select_promotion_candidate(candidates) == "standby"
        fo.fence_and_promote(authority=_authority(quorum), candidate_node="standby", current_primaries=["former-primary"], pg_bin=BIN,
                             candidate_dir=c.s_dir, candidate_url=new_url, former_fencer=LocalProcessFencer(BIN, c.p_dir, c.p_port),
                             former_node="former-primary", revoke_former=lambda: _revoke_leader(quorum), after_promote=lambda: c.hand_over(new_url))

        core_b = _start(rep, "cyc-b", new_url, quorum, "node-b")
        epoch_b = fo.attach_target_to_authority(authority=_authority(quorum), node="node-b", target=ft.FencedTarget(new_url), resource=res)
        assert epoch_b > epoch_a
        auth_b, _appr_b, _promo_b = _issue(rep, core_b, "cyc-b")
        assert auth_b["payload"]["fencing_epoch"] == epoch_b
        target_new = _target(new_url)
        with pytest.raises(ft.StaleEpoch):
            ft.execute(target_new, resource=res, authorization_id="cyc-replay", epoch=epoch_a, key="k", value="stale", payload=auth_a["payload"])
        assert ft.execute(target_new, resource=res, authorization_id=auth_b["payload"]["authorization_id"], epoch=epoch_b,
                          key="k", value="b", payload=auth_b["payload"])["applied"]
        core_b.close()

        new_timeline = fo.promoted_timeline(new_url)
        assert new_timeline > fo.timeline_from_control(c.p_dir, BIN), "the promoted server must be on a newer timeline"
        fo.rejoin_as_standby(authority=_authority(quorum), node="former-primary", pg_bin=BIN, former_dir=c.p_dir, former_port=c.p_port,
                             new_primary_url=new_url, new_primary_port=c.s_port, promoted_timeline=new_timeline)
        with psycopg.connect(old_url, autocommit=True) as rejoined:
            assert rejoined.execute("select pg_is_in_recovery()").fetchone()[0] is True
            assert rejoined.execute("select count(*) from ledger_events").fetchone()[0] >= 1
        assert fo.received_timeline(old_url) == new_timeline, "the rejoined node must stream the promoted timeline"
    finally:
        rep.close()


def test_repeated_failover_cycles_keep_one_writable_authority_each_time(tmp_path, quorum):  # noqa: F811
    """Two complete cycles. After every cycle exactly one node accepts writes, each epoch is strictly newer, and the target refuses the
    earlier epochs. Each cycle's hybrid authorization is stamped with the epoch that is current at issuance."""
    res = f"rep-{uuid.uuid4().hex[:6]}"
    rep = HybridReplication(tmp_path, sync=False, hints=True)
    try:
        c = rep.cluster
        urls = {"p": rep.database, "s": rep.standby_database}
        dirs = {"p": c.p_dir, "s": c.s_dir}
        ports = {"p": c.p_port, "s": c.s_port}
        serving, standby = "p", "s"
        cores: list = []
        core = _start(rep, "rep-1", urls[serving], quorum, "rep-node-1", migrate=True)
        cores.append(core)
        epochs = [_authority(quorum).current()[0]]
        target = _target(urls[serving])
        target.advance_epoch(res, epochs[0])
        for cycle in range(2):
            acked = fo.acknowledged_lsn(urls[serving])
            _wait_received(urls[standby], acked)
            cores[-1].kill()
            subprocess.check_call([str(BIN / "pg_ctl"), "stop", "-D", str(dirs[serving]), "-m", "immediate", "-w"], timeout=120)
            former_id = _holder_or(quorum, f"node-{serving}")
            fo.fence_and_promote(authority=_authority(quorum), candidate_node="standby", current_primaries=[former_id], pg_bin=BIN,
                                 candidate_dir=dirs[standby], candidate_url=urls[standby],
                                 former_fencer=LocalProcessFencer(BIN, dirs[serving], ports[serving]), former_node=former_id,
                                 revoke_former=lambda: _authority(quorum).revoke_current())
            new_core = _start(rep, f"rep-{cycle + 2}", urls[standby], quorum, f"rep-node-{cycle + 2}")
            cores.append(new_core)
            epoch = fo.attach_target_to_authority(authority=_authority(quorum), node=f"rep-node-{cycle + 2}",
                                                  target=ft.FencedTarget(urls[standby]), resource=res)
            assert epoch > epochs[-1], "every cycle moves to a strictly newer epoch"
            epochs.append(epoch)
            auth, _appr, _promo = _issue(rep, new_core, f"rep-{cycle}")
            assert auth["payload"]["fencing_epoch"] == epoch, (auth["payload"], epoch)
            with psycopg.connect(urls[standby], autocommit=True) as c2:
                assert c2.execute("select pg_is_in_recovery()").fetchone()[0] is False
            with pytest.raises(ft.StaleEpoch):
                ft.execute(ft.FencedTarget(urls[standby]), resource=res, authorization_id=f"rep-old-{cycle}-{uuid.uuid4().hex[:6]}",
                           epoch=epochs[-2], key="k", value="old", payload={})
            new_tl = fo.promoted_timeline(urls[standby])
            fo.rejoin_as_standby(authority=_authority(quorum), node=f"node-{serving}", pg_bin=BIN, former_dir=dirs[serving], former_port=ports[serving],
                                 new_primary_url=urls[standby], new_primary_port=ports[standby], promoted_timeline=new_tl)
            assert fo.received_timeline(urls[serving]) == new_tl, "the rejoined node must stream the new timeline"
            serving, standby = standby, serving
            for old in cores[:-1]:
                old.close()
            cores = [new_core]
        assert len(set(epochs)) == len(epochs)
    finally:
        for k in cores:
            k.close()
        rep.close()


def test_interrupted_promotion_resumes_without_a_second_authority(tmp_path, quorum):  # noqa: F811
    res = f"intr-{uuid.uuid4().hex[:6]}"
    rep = HybridReplication(tmp_path, sync=False, hints=True)
    try:
        c = rep.cluster
        standby_url, primary_url = rep.standby_database, rep.database
        schema = _start(rep, "intr-schema", primary_url, quorum, "intr-schema", migrate=True)
        schema.close()
        _target(primary_url)
        c.wait_caught_up()
        subprocess.check_call([str(BIN / "pg_ctl"), "stop", "-D", str(c.p_dir), "-m", "immediate", "-w"], timeout=120)
        former = _holder_or(quorum, "former-primary")
        promote = lambda: fo.fence_and_promote(authority=_authority(quorum), candidate_node="standby", current_primaries=[former], pg_bin=BIN,
                                               candidate_dir=c.s_dir, candidate_url=standby_url,
                                               former_fencer=LocalProcessFencer(BIN, c.p_dir, c.p_port), former_node=former,
                                               revoke_former=lambda: _authority(quorum).revoke_current())
        promote()
        died = _start(rep, "intr-dies", standby_url, quorum, "intr-first")
        died.kill()  # the interruption: the first serving Core is gone before it attaches the target
        # The operator's fencing step for the stopped Core's node: a takeover is refused until its holder is recorded as fenced.
        _authority(quorum).record_node_fenced("intr-first")
        promote()  # the resumed run: idempotent, and it yields one authority
        core = _start(rep, "intr-resumed", standby_url, quorum, "intr-second")
        try:
            epoch = fo.attach_target_to_authority(authority=_authority(quorum), node="intr-second", target=ft.FencedTarget(standby_url), resource=res)
            auth, _appr, _promo = _issue(rep, core, "intr")
            assert auth["payload"]["fencing_epoch"] == epoch
            assert _authority(quorum).current()[1] == "intr-second"
        finally:
            core.close()
    finally:
        rep.close()
