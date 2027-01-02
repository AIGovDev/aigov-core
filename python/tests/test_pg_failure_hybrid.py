"""Failure matrix over the hybrid lifecycle (migrated from test_pg_failure_matrix.py; mapping in hybrid_migrations.json).

A Core process is terminated at a transaction boundary of the commit (the fault-injection build, crash points pg_after_lock,
pg_before_commit, pg_after_commit); the network between a Core and PostgreSQL is cut and restored. The assertions of the original tests
are kept: a terminated commit records nothing and consumes nothing; a commit that was recorded before the crash is not performed again on
retry and is not consumed twice; a cut refuses without consuming, and the same call succeeds after reconnection. Requires the fault build.
"""

from __future__ import annotations

import time
import urllib.error
import urllib.request

import psycopg
import pytest

from _hybrid_replication import TENANT, HybridReplication
from test_pg_multihost_http import ADMIN_URL, FAULT_BIN
from test_pg_failure_matrix import TcpCut  # the transport cut between a Core and PostgreSQL (unchanged)
from test_pg_failover_dpv import BIN_DIR
from urllib.parse import urlsplit

pytestmark = pytest.mark.skipif(not (ADMIN_URL and FAULT_BIN.exists() and (BIN_DIR / "pg_ctl").exists()),
                                reason="needs AIGOV_TEST_PG_ADMIN_URL, DPV_PG_BIN and the fault-injection build")


def _rows(url: str) -> int:
    with psycopg.connect(url) as conn:
        return conn.execute("select count(*) from ledger_events where tenant_id = %s", (TENANT,)).fetchone()[0]


def _ready(url: str) -> int:
    try:
        return urllib.request.urlopen(url + "/ready", timeout=5).status
    except urllib.error.HTTPError as exc:
        return exc.code


@pytest.mark.parametrize("point", ["pg_after_lock", "pg_before_commit"])
def test_termination_before_commit_records_nothing_and_leaves_the_approval_usable(tmp_path, point):
    rep = HybridReplication(tmp_path, sync=True)
    try:
        healthy = rep.core("healthy", durability="single_node")
        promo, approval = rep.approve(healthy, f"term-{point}")
        status, auth = rep.authorize(healthy, promo, approval)
        assert status == 200, auth
        before = _rows(rep.database)
        crashing = rep.deployment.start_core(f"crash-{point}", extra_env={"AIGOV_DB_DURABILITY": "single_node", "AIGOV_ENVIRONMENT": "dev", "AIGOV_TEST_FAULT_INJECTION": "1", "AIGOV_TEST_CRASH_AT": point, "AIGOV_AUTO_MIGRATE": None}, core_bin=FAULT_BIN)
        performed: list = []
        out = rep.deployment.integration(crashing, f"crash-exec-{point}", lambda t, a, e: performed.append(a) or {"success": True}, promo["run_id"]).execute("model_promoted", promo, authorization=auth, approval=approval)
        assert not out.executed and performed == [], out
        assert crashing.proc.wait(timeout=10) == 137
        assert _rows(rep.database) == before, "a terminated transaction must leave no record"
        assert rep.counts(promo["run_id"]) == (0, 0), "and must consume nothing"

        # The approval is still usable: another host commits it exactly once.
        again = rep.deployment.integration(healthy, f"ok-exec-{point}", lambda t, a, e: performed.append(a) or {"success": True}, promo["run_id"]).execute("model_promoted", promo, authorization=auth, approval=approval)
        assert again.executed and len(performed) == 1, again
        assert rep.counts(promo["run_id"]) == (1, 1)
    finally:
        rep.close()


def test_termination_after_commit_before_the_response_is_recovered_by_the_retry(tmp_path):
    """The record and the consumption are committed; the client never receives the response. The retry on another host confirms the
    original record and performs nothing, and nothing is consumed twice."""
    rep = HybridReplication(tmp_path, sync=True)
    try:
        # Every Core that touches this run is in the same environment: Core tags a run with its environment and refuses another.
        healthy = rep.core("retry-host", durability="single_node", extra_env={"AIGOV_ENVIRONMENT": "dev"})
        promo, approval = rep.approve(healthy, "after-commit")
        status, auth = rep.authorize(healthy, promo, approval)
        assert status == 200, auth
        crashing = rep.deployment.start_core("crash-after-commit", extra_env={"AIGOV_DB_DURABILITY": "single_node", "AIGOV_ENVIRONMENT": "dev", "AIGOV_TEST_FAULT_INJECTION": "1", "AIGOV_TEST_CRASH_AT": "pg_after_commit", "AIGOV_AUTO_MIGRATE": None}, core_bin=FAULT_BIN)
        performed: list = []
        lost = rep.deployment.integration(crashing, "lost-exec", lambda t, a, e: performed.append(a) or {"success": True}, promo["run_id"]).execute("model_promoted", promo, authorization=auth, approval=approval)
        assert not lost.executed and performed == []
        assert crashing.proc.wait(timeout=10) == 137
        assert rep.counts(promo["run_id"]) == (1, 1), "the commit happened before the crash"
        retry = rep.deployment.integration(healthy, "retry-exec", lambda t, a, e: performed.append(a) or {"success": True}, promo["run_id"]).execute("model_promoted", promo, authorization=auth, approval=approval)
        assert not retry.executed and performed == [], retry
        assert retry.reason == "already_committed", retry
        assert rep.counts(promo["run_id"]) == (1, 1), "nothing is consumed twice"
    finally:
        rep.close()


def test_a_network_interruption_refuses_and_reconnection_recovers(tmp_path):
    rep = HybridReplication(tmp_path, sync=True)
    parts = urlsplit(rep.database)
    cut = TcpCut(parts.hostname, parts.port or 5432)
    try:
        operator = rep.core("operator", durability="single_node")  # migrates the schema first, as an operator does
        promo, approval = rep.approve(operator, "netcut")
        proxied = rep.deployment.start_core("via-proxy", extra_env={"AIGOV_DB_DURABILITY": "single_node", "AIGOV_DATABASE_URL": cut.url(rep.database), "AIGOV_AUTO_MIGRATE": None})
        cut.cut()
        cut.open = False
        status, body = rep.authorize(proxied, promo, approval)
        assert status != 200 and "authorization" not in body, (status, body)
        assert rep.counts(promo["run_id"]) == (0, 0), "a refused call consumes nothing"
        assert _ready(proxied.url) == 503, "not ready while the database is unreachable"
        cut.restore()
        assert _ready(proxied.url) == 200, "ready again once the path is back"
        status, auth = rep.authorize(proxied, promo, approval)
        assert status == 200, auth
        performed: list = []
        out = rep.deployment.integration(proxied, "net-exec", lambda t, a, e: performed.append(a) or {"success": True}, promo["run_id"]).execute("model_promoted", promo, authorization=auth, approval=approval)
        assert out.executed and len(performed) == 1
        assert rep.counts(promo["run_id"]) == (1, 1)
    finally:
        cut.close()
        rep.close()


# ---- PostgreSQL restart during issuance (an isolated container; the fixture is the legacy one, unchanged) -----------------------------

from test_pg_failure_matrix import _database_url_for, _docker, _wait_for_postgres, isolated_postgres  # noqa: E402,F401
from _hybrid_deployment import Deployment  # noqa: E402
from _hybrid_replication import replication_config, promotion  # noqa: E402


def test_a_restart_of_postgres_during_issuance_never_duplicates_an_authorization(tmp_path, isolated_postgres):  # noqa: F811
    import threading
    import uuid as _uuid

    name, pg_url = isolated_postgres
    dbname = f"aigov_hy_{_uuid.uuid4().hex[:10]}"
    with psycopg.connect(pg_url, autocommit=True) as admin:
        admin.execute(f'create database "{dbname}"')
    db_url = _database_url_for(pg_url, dbname)
    dep = Deployment(tmp_path, db_url, replication_config())
    try:
        first = dep.start_core("restart-a", extra_env={"AIGOV_DB_DURABILITY": "single_node", "AIGOV_AUTO_MIGRATE": "1"})
        second = dep.start_core("restart-b", extra_env={"AIGOV_DB_DURABILITY": "single_node", "AIGOV_AUTO_MIGRATE": None})
        promo = promotion("run-restart", "restart")
        approval = dep.approve(first, f"restart-{_uuid.uuid4().hex[:6]}", promo)
        # Each attempt authorizes and commits through its own executor, on one of two hosts.
        auth_integ = dep.integration(first, "auth-probe", lambda *a, **k: {"success": True}, promo["run_id"])
        auth = auth_integ.authorize(tool="model_promoted", approval_id=approval["payload"]["approval_id"], promotion_payload=promo)
        performed: list = []
        results: list = []
        lock = threading.Lock()

        def attempt(i: int) -> None:
            host = (first, second)[i % 2]
            integ = dep.integration(host, f"restart-exec-{i}", lambda t, a, e: performed.append(a) or {"success": True}, promo["run_id"])
            try:
                out = integ.execute("model_promoted", promo, authorization=auth, approval=approval)
            except Exception:  # a transport failure: the outcome is unknown to the client
                out = None
            with lock:
                results.append(out)

        threads = [threading.Thread(target=attempt, args=(i,)) for i in range(16)]
        for t in threads:
            t.start()
        time.sleep(0.05)
        _docker("restart", name)
        for t in threads:
            t.join(timeout=300)
        _wait_for_postgres(pg_url)

        consumed, promoted = rep_counts(db_url, promo["run_id"])
        executed = [r for r in results if r is not None and r.executed]
        assert consumed <= 1 and promoted == consumed, (consumed, promoted)
        assert len(performed) <= consumed, "no side effect without a recorded commit"
        assert len(executed) <= consumed, "a host told 'executed' must find the commit in the database"
        # After recovery the same authorization is not consumed again.
        after = dep.integration(first, "after-restart", lambda t, a, e: performed.append(a) or {"success": True}, promo["run_id"]).execute("model_promoted", promo, authorization=auth, approval=approval)
        assert not after.executed, after
        assert rep_counts(db_url, promo["run_id"]) == (consumed, promoted)
    finally:
        dep.close()


def rep_counts(db_url: str, run: str) -> tuple[int, int]:
    with psycopg.connect(db_url) as conn:
        consumed = conn.execute("select count(*) from approval_consumptions where tenant_id = %s", (TENANT,)).fetchone()[0]
        promoted = conn.execute("select count(*) from ledger_events where tenant_id = %s and run_id = %s and event_type = 'model_promoted'", (TENANT, run)).fetchone()[0]
    return consumed, promoted
