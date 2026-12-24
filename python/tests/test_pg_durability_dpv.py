"""Durability fail-closed guard for database-backed authorization issuance.

Every append verifies, on the primary and inside its transaction, that the configuration makes a commit wait for a synchronous
standby. When it does not, the append is refused with DURABILITY_UNVERIFIED and nothing is recorded. Nothing falls back to
asynchronous commits. The explicit single_node mode is the only way to issue without a standby, and it is not zero-loss HA.

These tests convert the earlier recorded violations into passing regression tests:
- an asynchronous primary now refuses issuance, so a consumption cannot be acknowledged and then lost;
- a promoted standby that still requires its former standby refuses quickly, instead of hanging.
"""

from __future__ import annotations

import json
import time
import uuid

import psycopg
import pytest

from test_pg_failover_dpv import Cluster, _event, _issued_event_ids, _new_approval, _post  # noqa: F401
from test_pg_multihost_http import _assert_duplicate_ack, _committed_record_hash, _consumption_rows
from test_pg_multihost_http import Core, _chain_from_database, TENANT  # noqa: F401
from test_crash_consistency_core import free_port  # noqa: F401

pytestmark = pytest.mark.skipif(
    not __import__("os").environ.get("DPV_PG_BIN"), reason="set DPV_PG_BIN to a PostgreSQL bin directory"
)


def _refused_durability(status: int, body: dict) -> bool:
    return status == 503 and "DURABILITY_UNVERIFIED" in json.dumps(body)


def _clear_sync_names(url: str) -> None:
    # ALTER SYSTEM does not accept bind parameters; the value is a fixed literal.
    with psycopg.connect(url, autocommit=True) as c:
        c.execute("alter system set synchronous_standby_names = ''")
        c.execute("select pg_reload_conf()")
    time.sleep(1)


def test_supported_sync_configuration_issues_and_records_the_authorization(tmp_path):
    c = Cluster(tmp_path / "pg", sync=True)
    try:
        db = c.create_db("durok")
        url = c.url(c.p_port, db)
        host = Core(tmp_path, "durok-host", db_url=url, migrate=True, extra_env={"AIGOV_DB_DURABILITY": "sync"})
        try:
            approval, call = _new_approval(url)
            ev = _event(approval, call)
            status, body = _post(host, ev)
            assert status == 200 and body.get("execution_authorization"), (status, body)
            assert ev["event_id"] in _issued_event_ids(url)
        finally:
            host.close()
    finally:
        c.stop()


def test_empty_synchronous_standby_names_refuses_and_records_nothing(tmp_path):
    c = Cluster(tmp_path / "pg", sync=True)
    try:
        db = c.create_db("durempty")
        url = c.url(c.p_port, db)
        host = Core(tmp_path, "durempty-host", db_url=url, migrate=True, extra_env={"AIGOV_DB_DURABILITY": "sync"})
        try:
            _clear_sync_names(url)
            approval, call = _new_approval(url)
            ev = _event(approval, call)
            status, body = _post(host, ev, timeout=30)
            assert _refused_durability(status, body), (status, body)
            assert ev["event_id"] not in _issued_event_ids(url)
        finally:
            host.close()
    finally:
        c.stop()


def test_asynchronous_primary_refuses_issuance_so_no_unsafe_acknowledgement_exists(tmp_path):
    """The earlier recorded violation: a consumption acknowledged on an asynchronous primary could be lost on failover and then
    authorized again. The guard refuses the append, so nothing is acknowledged and nothing can be lost this way."""
    c = Cluster(tmp_path / "pg", sync=False)
    try:
        db = c.create_db("duras")
        url = c.url(c.p_port, db)
        host = Core(tmp_path, "duras-host", db_url=url, migrate=True, extra_env={"AIGOV_DB_DURABILITY": "sync"})
        try:
            approval, call = _new_approval(url)
            ev = _event(approval, call)
            status, body = _post(host, ev, timeout=30)
            assert _refused_durability(status, body), (status, body)
            assert ev["event_id"] not in _issued_event_ids(url)
            assert _chain_from_database(url, TENANT) == 1  # only the approval; no authorization was recorded
        finally:
            host.close()
    finally:
        c.stop()


def test_synchronous_commit_off_refuses(tmp_path):
    c = Cluster(tmp_path / "pg", sync=True)
    try:
        db = c.create_db("duroff")
        url = c.url(c.p_port, db)
        host = Core(tmp_path, "duroff-host", db_url=url, migrate=True, extra_env={"AIGOV_DB_DURABILITY": "sync"})
        try:
            with psycopg.connect(url, autocommit=True) as conn:
                conn.execute("alter system set synchronous_commit = 'off'")
                conn.execute("select pg_reload_conf()")
            time.sleep(1)
            approval, call = _new_approval(url)
            status, body = _post(host, _event(approval, call), timeout=30)
            assert _refused_durability(status, body), (status, body)
        finally:
            host.close()
    finally:
        c.stop()


def test_explicit_single_node_mode_is_the_only_way_to_issue_without_a_standby(tmp_path):
    c = Cluster(tmp_path / "pg", sync=False)
    try:
        db = c.create_db("dursingle")
        url = c.url(c.p_port, db)
        host = Core(tmp_path, "dursingle-host", db_url=url, migrate=True, extra_env={"AIGOV_DB_DURABILITY": "single_node"})
        try:
            approval, call = _new_approval(url)
            ev = _event(approval, call)
            status, body = _post(host, ev, timeout=30)
            assert status == 200 and body.get("execution_authorization"), (status, body)
        finally:
            host.close()
    finally:
        c.stop()


def test_unknown_durability_mode_fails_closed(tmp_path):
    c = Cluster(tmp_path / "pg", sync=True)
    try:
        db = c.create_db("durbad")
        url = c.url(c.p_port, db)
        host = Core(tmp_path, "durbad-host", db_url=url, migrate=True, extra_env={"AIGOV_DB_DURABILITY": "async"})
        try:
            approval, call = _new_approval(url)
            status, body = _post(host, _event(approval, call), timeout=30)
            assert _refused_durability(status, body), (status, body)
        finally:
            host.close()
    finally:
        c.stop()


def test_promoted_standby_that_still_requires_its_former_standby_refuses_quickly(tmp_path):
    """The earlier recorded finding: a promoted standby blocked every commit until an operator cleared its synchronous setting. It
    now refuses at once with DURABILITY_UNVERIFIED, which is an availability cost that stays visible, not a hang.

    Approvals are created before the primary is killed: a direct database write on the promoted server would wait on the same
    stale setting, and that wait is what the guard now replaces for Core appends."""
    c = Cluster(tmp_path / "pg", sync=True)
    try:
        db = c.create_db("durpro")
        url = c.url(c.p_port, db)
        Core(tmp_path, "durpro-schema", db_url=url, migrate=True).close()
        approval1, call1 = _new_approval(url)
        approval2, call2 = _new_approval(url)
        c.wait_caught_up()
        c.kill_primary()
        c.promote()
        promoted = c.url(c.s_port, db)
        host = Core(tmp_path, "durpro-host", db_url=promoted, extra_env={"AIGOV_DB_DURABILITY": "sync"})
        try:
            start = time.time()
            status, body = _post(host, _event(approval1, call1), timeout=30)
            assert _refused_durability(status, body), (status, body)
            assert time.time() - start < 10, "refusal must be quick, not a hang"
            # Clearing the setting does not make writes safe: no synchronous standby exists, so issuance stays refused until a
            # standby is attached. The hand-over is not a way around the guard.
            c.hand_over(promoted)
            status, body = _post(host, _event(approval2, call2), timeout=30)
            assert _refused_durability(status, body), (status, body)
        finally:
            host.close()
    finally:
        c.stop()


def test_clearing_the_synchronous_setting_must_not_release_a_pending_acknowledgement(tmp_path):
    """Converted from a critical violation. The commit is released by the operator's change, but the acknowledgement barrier runs after
    the commit: no synchronous standby flushes the commit, so the authorization is withheld (DURABILITY_NOT_CONFIRMED)."""
    import threading

    from test_pg_failover_dpv import _post as _post_http

    c = Cluster(tmp_path / "pg", sync=True)
    try:
        db = c.create_db("durpend")
        url = c.url(c.p_port, db)
        host = Core(tmp_path, "durpend-host", db_url=url, migrate=True, extra_env={"AIGOV_DB_DURABILITY": "sync"})
        try:
            approval, call = _new_approval(url)
            ev = _event(approval, call)
            result: dict = {}
            with c.freeze_standby():
                t = threading.Thread(target=lambda: result.update(out=_post_http(host, ev, timeout=60)), daemon=True)
                t.start()
                time.sleep(2)  # the commit is now waiting for the frozen standby
                c.hand_over(url)  # operator clears the synchronous setting while the commit waits
                t.join(timeout=10)
                released_while_frozen = not t.is_alive() and "out" in result and result["out"][0] == 200
            assert not released_while_frozen, "a commit was acknowledged while its synchronous standby was still frozen"
            assert result["out"][0] == 503 and "DURABILITY_NOT_CONFIRMED" in json.dumps(result["out"][1]), result["out"]
        finally:
            host.close()
    finally:
        c.stop()


def test_a_refused_acknowledgement_is_recovered_by_an_idempotent_retry_with_exactly_one_authorization(tmp_path):
    """After DURABILITY_NOT_CONFIRMED the commit exists on the primary, but no authorization was disclosed. A retry of the same request
    must acknowledge the original record without redisclosing authorization once the barrier holds, and the approval must be consumed exactly once."""
    import threading

    from test_pg_failover_dpv import _post as _post_http

    c = Cluster(tmp_path / "pg", sync=True)
    try:
        db = c.create_db("durrec")
        url = c.url(c.p_port, db)
        host = Core(tmp_path, "durrec-host", db_url=url, migrate=True, extra_env={"AIGOV_DB_DURABILITY": "sync"})
        try:
            approval, call = _new_approval(url)
            ev = _event(approval, call)
            result: dict = {}
            with c.freeze_standby():
                t = threading.Thread(target=lambda: result.update(out=_post_http(host, ev, timeout=60)), daemon=True)
                t.start()
                time.sleep(2)
                c.hand_over(url)
                t.join(timeout=10)
            assert result["out"][0] == 503 and "execution_authorization" not in json.dumps(result["out"][1]), result["out"]

            # The barrier cannot hold while no synchronous requirement exists: a retry is refused and discloses nothing.
            status, body = _post(host, ev, timeout=30)
            assert status == 503 and "execution_authorization" not in json.dumps(body), (status, body)

            # Restore the synchronous requirement; the standby catches up.
            with psycopg.connect(url, autocommit=True) as conn:
                conn.execute("alter system set synchronous_standby_names = 'FIRST 1 (standby_sync)'")
                conn.execute("select pg_reload_conf()")
            c.wait_streaming()
            c.wait_caught_up()

            record_hash = _committed_record_hash(url, ev["event_id"])
            _assert_duplicate_ack(*_post(host, ev, timeout=60), record_hash)
            consumed, issued = _consumption_rows(url, approval)
            assert (consumed, issued) == (1, 1), (consumed, issued)
            assert ev["event_id"] in _issued_event_ids(url)
        finally:
            host.close()
    finally:
        c.stop()
