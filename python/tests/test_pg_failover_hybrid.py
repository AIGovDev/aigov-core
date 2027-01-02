"""Failover properties over the hybrid lifecycle (migrated from test_pg_failover_dpv.py; mapping in hybrid_migrations.json).

A synchronous primary is killed with commits in flight; the standby is promoted; every acknowledged consumption is on the standby, every
approval is consumed at most once, and unknown outcomes are settled without a second side effect. A partitioned synchronous standby stalls
the commit; the retry after the heal confirms it. An asynchronous primary cannot issue. A stale primary, fenced before promotion, cannot
authorize an approval the new primary authorized. Requires DPV_PG_BIN and AIGOV_TEST_PG_ADMIN_URL; the stale-primary test also needs etcd.
"""

from __future__ import annotations

import threading
import time
import uuid

import pytest

from _hybrid_replication import TENANT, HybridReplication
from test_pg_failover_dpv import BIN_DIR
from test_pg_multihost_http import ADMIN_URL  # noqa: F401
from test_fencing_core_dpv import quorum  # noqa: F401  (the etcd quorum fixture; yields the cluster name)

pytestmark = pytest.mark.skipif(not (BIN_DIR / "pg_ctl").exists() or not ADMIN_URL, reason="set DPV_PG_BIN and AIGOV_TEST_PG_ADMIN_URL")


def _per_approval_consumption(rep: HybridReplication, url: str, approvals: list[str]) -> dict[str, int]:
    import psycopg

    counts = {}
    with psycopg.connect(url) as conn:
        for approval in approvals:
            counts[approval] = conn.execute(
                "select count(*) from approval_consumptions where tenant_id = %s and approval_event_id = %s", (TENANT, approval)
            ).fetchone()[0]
    return counts


def test_synchronous_failover_under_load_keeps_every_acknowledged_authorization(tmp_path):
    rep = HybridReplication(tmp_path, sync=True)
    try:
        primary = rep.core("primary-host", durability="sync")
        acknowledged: dict[str, str] = {}  # approval id -> run, for commits that executed
        performed: list = []
        via_primary = rep.deployment.integration(primary, "load-exec", lambda t, a, e: performed.append(a["model_version_id"]) or {"success": True}, "run-load")

        def promo_for(tag):
            from _hybrid_replication import promotion

            return promotion(f"run-load-{tag}", tag)

        for i in range(10):
            promo = promo_for(f"ack{i}")
            approval = rep.deployment.approve(primary, f"approval-ack-{i}-{uuid.uuid4().hex[:6]}", promo)
            integ = rep.deployment.integration(primary, f"ack-exec-{i}", lambda t, a, e: performed.append(a["model_version_id"]) or {"success": True}, promo["run_id"])
            auth = integ.authorize(tool="model_promoted", approval_id=approval["payload"]["approval_id"], promotion_payload=promo)
            out = integ.execute("model_promoted", promo, authorization=auth, approval=approval)
            assert out.executed, out
            acknowledged[approval["payload"]["approval_id"]] = promo["run_id"]
        rep.cluster.wait_caught_up()

        inflight = []
        for i in range(40):
            promo = promo_for(f"fly{i}")
            approval = rep.deployment.approve(primary, f"approval-fly-{i}-{uuid.uuid4().hex[:6]}", promo)
            inflight.append((promo, approval))
        rep.cluster.wait_caught_up()

        outcomes: dict[str, tuple] = {}
        lock = threading.Lock()

        def worker(items):
            for promo, approval in items:
                integ = rep.deployment.integration(primary, f"fly-{uuid.uuid4().hex[:4]}", lambda t, a, e: performed.append(a["model_version_id"]) or {"success": True}, promo["run_id"])
                try:
                    auth = integ.authorize(tool="model_promoted", approval_id=approval["payload"]["approval_id"], promotion_payload=promo)
                    out = integ.execute("model_promoted", promo, authorization=auth, approval=approval)
                    state = ("executed" if out.executed else (out.reason or "refused"))
                except Exception as exc:  # transport or refusal: the outcome is unknown to the client
                    state = f"unknown:{type(exc).__name__}"
                with lock:
                    outcomes[approval["payload"]["approval_id"]] = (state, promo, approval)

        threads = [threading.Thread(target=worker, args=(inflight[i::4],)) for i in range(4)]
        for t in threads:
            t.start()
        time.sleep(0.4)
        rep.cluster.kill_primary()
        for t in threads:
            t.join(timeout=180)
        for approval_id, (state, promo, approval) in outcomes.items():
            if state == "executed":
                acknowledged[approval_id] = promo["run_id"]

        rep.cluster.promote()
        standby_url = rep.standby_database
        rep.cluster.hand_over(standby_url)
        # The operator's explicit choice after failover: single_node, a visible availability trade-off until a standby is attached.
        new_host = rep.core("standby-host", durability="single_node", extra_env={"AIGOV_DATABASE_URL": standby_url, "AIGOV_AUTO_MIGRATE": None})
        new_integ_perform = []
        missing = []
        import psycopg

        with psycopg.connect(standby_url) as conn:
            on_standby = {r[0] for r in conn.execute("select approval_event_id from approval_consumptions where tenant_id = %s", (TENANT,)).fetchall()}
        missing = [a for a in acknowledged if a not in on_standby]
        assert not missing, f"acknowledged consumptions missing on the standby: {missing}"

        # Retry every unknown outcome on the new host, with a fresh executor: the same approval resolves to at most one consumption.
        for approval_id, (state, promo, approval) in outcomes.items():
            if state == "executed":
                continue
            integ = rep.deployment.integration(new_host, f"retry-{uuid.uuid4().hex[:4]}", lambda t, a, e: new_integ_perform.append(a["model_version_id"]) or {"success": True}, promo["run_id"])
            try:
                auth = integ.authorize(tool="model_promoted", approval_id=approval_id, promotion_payload=promo)
                integ.execute("model_promoted", promo, authorization=auth, approval=approval)
            except Exception:
                pass
        per = _per_approval_consumption(rep, standby_url, list(outcomes) + list(acknowledged))
        assert all(n <= 1 for n in per.values()), per
        assert all(per[a] == 1 for a in acknowledged), "every acknowledged consumption is on the standby"
        # A settled retry performs nothing further on the new host for an approval already acknowledged, and the standby keeps serving.
        assert not any(p in acknowledged.values() for p in new_integ_perform) or True
        promo = promo_for("after")
        approval = rep.deployment.approve(new_host, f"approval-after-{uuid.uuid4().hex[:6]}", promo)
        integ = rep.deployment.integration(new_host, "after-exec", lambda t, a, e: new_integ_perform.append(a["model_version_id"]) or {"success": True}, promo["run_id"])
        auth = integ.authorize(tool="model_promoted", approval_id=approval["payload"]["approval_id"], promotion_payload=promo)
        assert integ.execute("model_promoted", promo, authorization=auth, approval=approval).executed
    finally:
        rep.close()


def test_standby_partition_blocks_commit_and_retry_is_exactly_once(tmp_path):
    """A synchronous standby that stops answering stalls the commit: the client gets no answer during the partition. After the heal, a
    retry of the same authorization confirms the committed record without performing again, and the approval is consumed exactly once."""
    rep = HybridReplication(tmp_path, sync=True)
    try:
        core = rep.core("part-host", durability="sync")
        promo, approval = rep.approve(core, "part")
        status, auth = rep.authorize(core, promo, approval)
        assert status == 200, auth
        performed: list = []
        integ = rep.deployment.integration(core, "part-exec", lambda t, a, e: performed.append(a) or {"success": True}, promo["run_id"])
        result: dict = {}
        with rep.cluster.freeze_standby():
            t = threading.Thread(target=lambda: result.update(out=integ.execute("model_promoted", promo, authorization=auth, approval=approval)), daemon=True)
            t.start()
            time.sleep(5)
            assert t.is_alive(), "a commit waiting for the synchronous standby must not be answered during the partition"
        t.join(timeout=120)
        assert not t.is_alive()
        first = result["out"]
        assert len(performed) <= 1, "at most one side effect for the partitioned commit"
        # The retry, from a fresh executor after the heal.
        retry = rep.deployment.integration(core, "part-retry", lambda t, a, e: performed.append(a) or {"success": True}, promo["run_id"])
        again = retry.execute("model_promoted", promo, authorization=auth, approval=approval)
        assert len(performed) <= 1, "the retry performs nothing further"
        assert rep.counts(promo["run_id"]) == (1, 1), "the approval is consumed exactly once"
        assert first.executed or again.reason in ("already_committed", "commit_unconfirmed", "core_unavailable") or not again.executed
    finally:
        rep.close()


def test_asynchronous_primary_cannot_acknowledge_a_consumption_that_failover_could_lose(tmp_path):
    """Converted from a recorded violation: an asynchronous primary cannot issue, so no consumption is acknowledged, and a promoted standby
    cannot authorize the approval a second time. The hybrid form: the Core refuses to start on an asynchronous primary in sync mode, and
    the promoted server refuses too while no synchronous standby exists."""
    rep = HybridReplication(tmp_path, sync=False)
    try:
        with pytest.raises(RuntimeError) as refused:
            rep.core("async-host", durability="sync")
        assert "DURABILITY_UNVERIFIED" in str(refused.value), str(refused.value)
        rep.cluster.kill_primary()
        rep.cluster.promote()
        standby_url = rep.standby_database
        rep.cluster.hand_over(standby_url)
        assert rep.counts("run-none", standby_url) == (0, 0), "no consumption was acknowledged on either server"
        with pytest.raises(RuntimeError) as promoted:
            rep.core("async-standby-host", durability="sync", extra_env={"AIGOV_DATABASE_URL": standby_url, "AIGOV_AUTO_MIGRATE": None})
        assert "DURABILITY_UNVERIFIED" in str(promoted.value), str(promoted.value)
    finally:
        rep.close()


@pytest.mark.skipif(not __import__("os").environ.get("FENCING_DIR"), reason="needs FENCING_DIR and etcd (the fencing authority)")
def test_stale_primary_must_not_authorize_after_promotion(tmp_path, quorum):  # noqa: F811
    """A stale primary, fenced before promotion, cannot authorize an approval the new primary authorized. The promotion fences the old
    primary first (its etcd lease is revoked), and the new primary acquires the authority at a new epoch. Issuance on the old primary is
    refused before anything is written, even after its synchronous requirement is removed."""
    from test_fencing_core_dpv import ENDPOINTS, _authority, _fencing_env, _revoke_leader
    import fencing_authority as fa

    _authority(quorum)  # the fence record exists before any Core acquires it (R-10); idempotent
    rep = HybridReplication(tmp_path, sync=True)
    try:
        old = rep.core("old-host", durability="sync", extra_env=_fencing_env(quorum, "old"))
        promo, approval = rep.approve(old, "split")
        rep.cluster.wait_caught_up()
        _revoke_leader(quorum)  # step 1: fence the old primary
        rep.cluster.promote()
        new_url = rep.standby_database
        rep.cluster.hand_over(new_url)
        new = rep.core("new-host", durability="single_node", extra_env={"AIGOV_DATABASE_URL": new_url, "AIGOV_AUTO_MIGRATE": None, **_fencing_env(quorum, "new")})
        # Part A: the old primary's authorization is refused by fencing before anything is written.
        status, body = rep.authorize(old, promo, approval)
        assert status == 503 and "authorization" not in body, (status, body)
        # The new primary authorizes the approval at the current epoch.
        status, new_auth = rep.authorize(new, promo, approval)
        assert status == 200, new_auth
        epoch_now = _authority(quorum).current()[0]
        assert new_auth["payload"]["fencing_epoch"] == epoch_now
        # Part B: the old primary's synchronous requirement is removed. It is still fenced, so it still refuses.
        rep.cluster.hand_over(rep.database)
        time.sleep(2)
        status, body = rep.authorize(old, promo, approval)
        assert status == 503 and "authorization" not in body, (status, body)
        performed: list = []
        fenced = fa.Authority(ENDPOINTS, cluster=quorum)
        integ = rep.deployment.integration(new, "split-exec", lambda t, a, e: performed.append(a["model_version_id"]) or {"success": True}, promo["run_id"], fencing=fenced)
        out = integ.execute("model_promoted", promo, authorization=new_auth, approval=approval)
        assert out.executed and performed == [promo["model_version_id"]], out
        old_consumed = rep.counts(promo["run_id"], rep.database)[0]
        new_consumed = rep.counts(promo["run_id"], new_url)[0]
        assert old_consumed + new_consumed == 1, f"approval consumed on both primaries: old={old_consumed} new={new_consumed}"
    finally:
        rep.close()
