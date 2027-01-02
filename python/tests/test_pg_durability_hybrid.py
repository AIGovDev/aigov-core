"""Durability fail-closed properties over the hybrid lifecycle (migrated from test_pg_durability_dpv.py; mapping in hybrid_migrations.json).

Approval recording, authorization and commit all append through the ledger, which verifies the durability configuration inside its
transaction (DURABILITY_UNVERIFIED) and withholds any disclosure until a synchronous standby has the commit (DURABILITY_NOT_CONFIRMED).
Consumption is at commit (contract 3.3), so the consumption guarantees are asserted at commit. Requires DPV_PG_BIN and a release Core.
"""

from __future__ import annotations

import threading
import time
import uuid

import psycopg
import pytest

from _hybrid_replication import TENANT, HybridReplication
from test_pg_multihost_http import ADMIN_URL  # noqa: F401
from test_pg_failover_dpv import BIN_DIR

pytestmark = pytest.mark.skipif(not (BIN_DIR / "pg_ctl").exists() or not ADMIN_URL, reason="set DPV_PG_BIN and AIGOV_TEST_PG_ADMIN_URL")


def _refused(outcome, code: str) -> bool:
    return (not outcome.executed) and code in (outcome.reason or "")


def _alter(url: str, sql: str) -> None:
    with psycopg.connect(url, autocommit=True) as conn:
        conn.execute(sql)
        conn.execute("select pg_reload_conf()")
    time.sleep(1)


def test_supported_sync_configuration_issues_and_records_the_authorization(tmp_path):
    rep = HybridReplication(tmp_path, sync=True)
    try:
        core = rep.core("durok-host", durability="sync")
        promo, approval = rep.approve(core, "durok")
        status, body = rep.authorize(core, promo, approval)
        assert status == 200, body
        performed: list = []
        outcome = rep.commit(core, promo, approval, body, performed)
        assert outcome.executed and performed == [promo["model_version_id"]], outcome
        assert rep.counts(promo["run_id"]) == (1, 1)
    finally:
        rep.close()


def test_empty_synchronous_standby_names_refuses_and_records_nothing(tmp_path):
    rep = HybridReplication(tmp_path, sync=True)
    try:
        core = rep.core("durempty-host", durability="sync")
        promo, approval = rep.approve(core, "durempty")
        status, auth = rep.authorize(core, promo, approval)
        assert status == 200, auth
        _alter(rep.database, "alter system set synchronous_standby_names = ''")
        performed: list = []
        outcome = rep.commit(core, promo, approval, auth, performed)
        assert _refused(outcome, "durability"), outcome
        assert performed == []
        assert rep.counts(promo["run_id"]) == (0, 0), "nothing was recorded or consumed"
    finally:
        rep.close()


def test_asynchronous_primary_refuses_the_consuming_commit_so_no_unsafe_acknowledgement_exists(tmp_path):
    """The earlier recorded violation: a consumption acknowledged on an asynchronous primary could be lost on failover and then
    authorized again. On such a primary every ledger write is refused before anything is recorded, including the approval that a
    consumption would need, so nothing can be acknowledged and nothing can be lost this way."""
    from aigov_py.trusted import LifecycleRefused

    rep = HybridReplication(tmp_path, sync=False)
    try:
        # The Core refuses to start: its trust anchor is a write, and an asynchronous primary cannot confirm a synchronous commit.
        with pytest.raises(RuntimeError) as refused:
            rep.core("duras-host", durability="sync")
        assert "DURABILITY_UNVERIFIED" in str(refused.value), str(refused.value)
        assert rep.counts("run-none") == (0, 0)
    finally:
        rep.close()


def promotion_for_test(tag):
    from _hybrid_replication import promotion

    return promotion("run-none", tag)


def test_synchronous_commit_off_refuses(tmp_path):
    rep = HybridReplication(tmp_path, sync=True)
    try:
        core = rep.core("duroff-host", durability="sync")
        promo, approval = rep.approve(core, "duroff")
        status, auth = rep.authorize(core, promo, approval)
        assert status == 200, auth
        _alter(rep.database, "alter system set synchronous_commit = 'off'")
        performed: list = []
        outcome = rep.commit(core, promo, approval, auth, performed)
        assert _refused(outcome, "durability"), outcome
        assert performed == []
    finally:
        rep.close()


def test_explicit_single_node_mode_is_the_only_way_to_issue_without_a_standby(tmp_path):
    rep = HybridReplication(tmp_path, sync=False)
    try:
        core = rep.core("dursingle-host", durability="single_node")
        promo, approval = rep.approve(core, "dursingle")
        status, auth = rep.authorize(core, promo, approval)
        assert status == 200, auth
        performed: list = []
        outcome = rep.commit(core, promo, approval, auth, performed)
        assert outcome.executed and performed == [promo["model_version_id"]], outcome
    finally:
        rep.close()


def test_unknown_durability_mode_fails_closed(tmp_path):
    rep = HybridReplication(tmp_path, sync=True)
    try:
        # An unknown mode is a configuration that cannot be verified: the Core does not start, so nothing can be recorded.
        with pytest.raises(RuntimeError) as refused:
            rep.core("durbad-host", durability="async")
        assert "DURABILITY_UNVERIFIED" in str(refused.value) and "not a known mode" in str(refused.value), str(refused.value)
        assert rep.counts("run-durbad") == (0, 0)
    finally:
        rep.close()


def test_promoted_standby_that_still_requires_its_former_standby_refuses_quickly(tmp_path):
    """The earlier recorded finding: a promoted standby blocked every write until an operator cleared its synchronous setting. It now
    refuses at once, at startup and on every ledger write, with DURABILITY_UNVERIFIED: an availability cost that stays visible, not a
    hang. Clearing the setting does not make writes safe while no synchronous standby exists."""
    rep = HybridReplication(tmp_path, sync=True)
    try:
        c = rep.cluster
        schema_core = rep.core("durpro-schema", durability="sync")
        promo1, approval1 = rep.approve(schema_core, "durpro1")
        c.wait_caught_up()
        c.kill_primary()
        c.promote()
        promoted = rep.standby_database
        # No startup migration on the promoted host (the operator's step, not run here).
        env = {"AIGOV_DATABASE_URL": promoted, "AIGOV_AUTO_MIGRATE": None}
        start = time.time()
        with pytest.raises(RuntimeError) as refused:
            rep.core("durpro-host", durability="sync", extra_env=env)
        assert time.time() - start < 60, "the refusal must be quick, not a hang"
        assert "DURABILITY" in str(refused.value), str(refused.value)
        # Clearing the setting does not make writes safe: no synchronous standby exists, so the host still refuses to start.
        c.hand_over(promoted)
        start = time.time()
        with pytest.raises(RuntimeError) as again:
            rep.core("durpro-host-2", durability="sync", extra_env=env)
        assert time.time() - start < 60
        assert "DURABILITY" in str(again.value), str(again.value)
    finally:
        rep.close()


def test_clearing_the_synchronous_setting_must_not_release_a_pending_acknowledgement(tmp_path):
    """The commit is released by the operator's change, but the acknowledgement barrier runs after the commit: no synchronous standby
    flushes it, so the side effect is withheld (DURABILITY_NOT_CONFIRMED)."""
    rep = HybridReplication(tmp_path, sync=True)
    try:
        core = rep.core("durpend-host", durability="sync")
        promo, approval = rep.approve(core, "durpend")
        status, auth = rep.authorize(core, promo, approval)
        assert status == 200, auth
        performed: list = []
        integ = rep.deployment.integration(core, "durpend-exec", lambda t, a, e: performed.append(a) or {"success": True}, promo["run_id"])
        result: dict = {}
        with rep.cluster.freeze_standby():
            t = threading.Thread(target=lambda: result.update(out=integ.execute("model_promoted", promo, authorization=auth, approval=approval)), daemon=True)
            t.start()
            time.sleep(2)  # the commit is waiting for the frozen standby
            rep.cluster.hand_over(rep.database)  # the operator clears the synchronous setting while the commit waits
            t.join(timeout=10)
        outcome = result.get("out")
        # DURABILITY_NOT_CONFIRMED means the commit may be recorded: it is an unknown outcome, never a definitive refusal.
        assert outcome is not None and not outcome.executed, outcome
        assert outcome.reason == "core_unavailable", outcome
        assert performed == [], "no side effect while the commit is unconfirmed"
    finally:
        rep.close()


def test_a_refused_acknowledgement_is_recovered_by_an_idempotent_retry_with_exactly_one_consumption(tmp_path):
    """After DURABILITY_NOT_CONFIRMED the commit exists on the primary, but no side effect ran. A retry of the same authorization must
    confirm the original record without performing again, and the approval must be consumed exactly once."""
    rep = HybridReplication(tmp_path, sync=True)
    try:
        core = rep.core("durrec-host", durability="sync")
        promo, approval = rep.approve(core, "durrec")
        status, auth = rep.authorize(core, promo, approval)
        assert status == 200, auth
        performed: list = []
        integ = rep.deployment.integration(core, "durrec-exec", lambda t, a, e: performed.append(a) or {"success": True}, promo["run_id"])
        result: dict = {}
        with rep.cluster.freeze_standby():
            t = threading.Thread(target=lambda: result.update(out=integ.execute("model_promoted", promo, authorization=auth, approval=approval)), daemon=True)
            t.start()
            time.sleep(2)
            rep.cluster.hand_over(rep.database)
            t.join(timeout=10)
        assert result["out"] is not None and not result["out"].executed
        assert performed == []
        # The barrier cannot hold while no synchronous requirement exists: a retry is refused and performs nothing.
        other_host = rep.deployment.integration(core, "durrec-other", lambda t, a, e: performed.append(a) or {"success": True}, promo["run_id"])
        retry = other_host.execute("model_promoted", promo, authorization=auth, approval=approval)
        assert not retry.executed and performed == [], retry
        _alter(rep.database, "alter system set synchronous_standby_names = 'FIRST 1 (standby_sync)'")
        rep.cluster.wait_streaming()
        rep.cluster.wait_caught_up()
        # Now the synchronous requirement holds: the retry finds the original record. It is confirmed, not performed again: an unknown
        # outcome is reconciled, never assumed (commit-semantics.md). The approval is consumed exactly once.
        confirmed = rep.deployment.integration(core, "durrec-confirm", lambda t, a, e: performed.append(a) or {"success": True}, promo["run_id"]).execute("model_promoted", promo, authorization=auth, approval=approval)
        assert not confirmed.executed and performed == [], confirmed
        assert confirmed.reason == "already_committed", confirmed
        assert rep.counts(promo["run_id"]) == (1, 1), "exactly one consumption and one promotion"
    finally:
        rep.close()
