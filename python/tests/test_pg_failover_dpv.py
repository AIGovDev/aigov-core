"""PostgreSQL replication, failover, fencing and partitions under the database-backed Core.

Each test builds its own PostgreSQL 16 cluster (one primary, one streaming standby) under pytest's tmp_path, using the server binaries
named by DPV_PG_BIN, and removes it afterwards. Nothing here touches a shared or staging database. The admin connection is the
session-owned primary, and every test database name is checked by pg_guard before it is created.

Requires:  DPV_PG_BIN=<dir with initdb, pg_ctl, pg_basebackup>   and a release Core binary (AIGOV_TEST_CORE_BIN or rust/target/release).
Skipped otherwise.

Tests marked xfail(strict=True) record a verified violation of an invariant. They pass as expected failures today; when the
behaviour is fixed the strict marker turns them into failures so the marker is removed.
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

import pytest

import pg_guard
from test_crash_consistency_core import free_port
from test_pg_multihost_http import (
    AGENT_KEY,
    RUN,
    TENANT,
    Core,
    _approval,
    _authorization,
    _chain_from_database,
    _consequential,
    _consumption_rows,
    _inject_approval,
)

BIN_DIR = Path(os.environ.get("DPV_PG_BIN", ""))
pytestmark = pytest.mark.skipif(
    not (BIN_DIR / "pg_ctl").exists() or not (BIN_DIR / "pg_basebackup").exists(),
    reason="set DPV_PG_BIN to a PostgreSQL bin directory (initdb, pg_ctl, pg_basebackup)",
)

USER = "dpvadmin"


def _bin(name: str) -> str:
    return str(BIN_DIR / name)


class Cluster:
    """A session-owned primary and standby. sync=True makes the standby the synchronous one."""

    def __init__(self, root: Path, *, sync: bool) -> None:
        self.root = root
        self.p_dir = root / "primary"
        self.s_dir = root / "standby"
        self.p_port = free_port()
        self.s_port = free_port()
        self.standby_name = "standby_sync" if sync else "standby_async"
        self.env = {**os.environ, "LC_ALL": "C", "LANG": "C"}
        self._run("initdb", "-D", str(self.p_dir), "-U", USER, "--auth=trust", "-E", "UTF8")
        with open(self.p_dir / "postgresql.conf", "a") as f:
            f.write(
                f"port = {self.p_port}\nlisten_addresses = '127.0.0.1'\nunix_socket_directories = ''\n"
                "wal_level = replica\nmax_wal_senders = 10\nmax_replication_slots = 10\nhot_standby = on\n"
                "synchronous_commit = on\nfsync = on\n"
            )
            if sync:
                f.write(f"synchronous_standby_names = 'FIRST 1 ({self.standby_name})'\n")
        with open(self.p_dir / "pg_hba.conf", "a") as f:
            f.write("host replication dpvadmin 127.0.0.1/32 trust\nhost all all 127.0.0.1/32 trust\n")
        self._pg("start", "-D", str(self.p_dir), "-l", str(root / "primary.log"))
        self._run("pg_basebackup", "-h", "127.0.0.1", "-p", str(self.p_port), "-U", USER, "-D", str(self.s_dir),
                  "-X", "stream", "-c", "fast")
        # The standby's own settings; primary_conninfo names the application so the primary knows it as synchronous or not.
        with open(self.s_dir / "standby.signal", "w"):
            pass
        with open(self.s_dir / "postgresql.auto.conf", "a") as f:
            f.write(
                f"port = {self.s_port}\nlisten_addresses = '127.0.0.1'\nunix_socket_directories = ''\n"
                f"primary_conninfo = 'host=127.0.0.1 port={self.p_port} user={USER} application_name={self.standby_name}'\n"
            )
        os.chmod(self.s_dir, 0o700)
        self._pg("start", "-D", str(self.s_dir), "-l", str(root / "standby.log"))
        self.wait_streaming()

    # --- process control ---------------------------------------------------------------------------------------------------------

    def _run(self, name: str, *args: str) -> str:
        out = subprocess.run([_bin(name), *args], capture_output=True, text=True, env=self.env, timeout=120)
        if out.returncode != 0:
            raise RuntimeError(f"{name} {args}: {out.stdout}{out.stderr}")
        return out.stdout

    def _pg(self, *args: str) -> None:
        self._run("pg_ctl", *args, "-w")

    def admin_url(self) -> str:
        return f"postgresql://{USER}@127.0.0.1:{self.p_port}/postgres"

    def url(self, port: int, db: str) -> str:
        return f"postgresql://{USER}@127.0.0.1:{port}/{db}"

    def create_db(self, tag: str) -> str:
        import psycopg

        pg_guard.check_admin_url(self.admin_url())
        name = pg_guard.new_database_name(pg_guard.owner_id(), tag)
        with psycopg.connect(self.admin_url(), autocommit=True) as admin:
            admin.execute(f'create database "{name}"')
        return name

    def standby_state(self) -> list[tuple]:
        import psycopg

        with psycopg.connect(self.admin_url(), autocommit=True) as c:
            return c.execute("select application_name, sync_state, replay_lsn is not null from pg_stat_replication").fetchall()

    def wait_streaming(self, timeout: float = 60) -> None:
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                if any(name == self.standby_name and state in ("sync", "async") for name, state, _ in self.standby_state()):
                    return
            except Exception:
                pass
            time.sleep(0.3)
        raise RuntimeError("standby never streamed")

    def wait_caught_up(self, timeout: float = 30) -> None:
        import psycopg

        deadline = time.time() + timeout
        while time.time() < deadline:
            with psycopg.connect(self.admin_url(), autocommit=True) as c:
                lsn = c.execute("select pg_current_wal_lsn()").fetchone()[0]
                rep = c.execute("select replay_lsn from pg_stat_replication where application_name = %s",
                                (self.standby_name,)).fetchone()
            if rep and rep[0] is not None and _lsn(rep[0]) >= _lsn(lsn):
                return
            time.sleep(0.2)
        raise RuntimeError("standby did not catch up")

    def standby_pid(self) -> int:
        return int((self.s_dir / "postmaster.pid").read_text().splitlines()[0])

    def freeze_standby(self):
        """Stop every process of the standby (postmaster, WAL receiver, backends) so it neither receives nor acknowledges WAL."""
        import contextlib

        @contextlib.contextmanager
        def _frozen():
            pids = _process_tree(self.standby_pid())
            for pid in pids:
                os.kill(pid, signal.SIGSTOP)
            try:
                yield
            finally:
                for pid in pids:
                    try:
                        os.kill(pid, signal.SIGCONT)
                    except ProcessLookupError:
                        pass

        return _frozen()

    def hand_over(self, url: str) -> None:
        """The operator step after promotion: the promoted server must stop requiring the standby that was promoted away from."""
        import psycopg

        with psycopg.connect(url, autocommit=True) as c:
            c.execute("alter system set synchronous_standby_names = ''")
            c.execute("select pg_reload_conf()")

    def kill_primary(self) -> None:
        """Crash-like stop: no checkpoint, backends killed."""
        self._pg("stop", "-D", str(self.p_dir), "-m", "immediate")

    def promote(self, timeout: float = 60) -> None:
        self._pg("promote", "-D", str(self.s_dir))
        import psycopg

        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                with psycopg.connect(self.url(self.s_port, "postgres"), autocommit=True) as c:
                    if not c.execute("select pg_is_in_recovery()").fetchone()[0]:
                        return
            except Exception:
                pass
            time.sleep(0.3)
        raise RuntimeError("standby did not leave recovery")

    def stop(self) -> None:
        for d in (self.s_dir, self.p_dir):
            try:
                self._pg("stop", "-D", str(d), "-m", "immediate")
            except Exception:
                pass


def _process_tree(pid: int) -> list[int]:
    out = subprocess.run(["pgrep", "-P", str(pid)], capture_output=True, text=True).stdout.split()
    pids = [pid]
    for child in out:
        pids += _process_tree(int(child))
    return pids


def _lsn(text: str) -> int:
    hi, lo = text.split("/")
    return (int(hi, 16) << 32) + int(lo, 16)


@pytest.fixture()
def cluster(tmp_path):
    c = Cluster(tmp_path / "pg", sync=True)
    try:
        yield c
    finally:
        c.stop()


@pytest.fixture()
def async_cluster(tmp_path):
    c = Cluster(tmp_path / "pg", sync=False)
    try:
        yield c
    finally:
        c.stop()


# ---- HTTP helpers that keep the outcome explicit ---------------------------------------------------------------------------------

def _post(core: Core, body: dict, timeout: float = 30) -> tuple[int, dict]:
    """Returns (status, body). A transport error (timeout, refused connection) raises."""
    data = json.dumps(body).encode()
    req = urllib.request.Request(core.url + "/evidence", data=data, method="POST",
                                 headers={"Authorization": f"Bearer {AGENT_KEY}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, {"raw": raw.decode(errors="replace")}


def _issued_event_ids(url: str) -> set[str]:
    import psycopg

    with psycopg.connect(url) as c:
        return {r[0] for r in c.execute("select event_id from issued_authorizations where tenant_id = %s", (TENANT,)).fetchall()}


def _new_approval(url: str) -> tuple[str, str]:
    approval = f"human_approved-{uuid.uuid4().hex}"
    call = f"call-{uuid.uuid4().hex[:8]}"
    _inject_approval(url, approval, call)
    return approval, call


def _event(approval: str, call: str) -> dict:
    return _consequential(f"call-{uuid.uuid4().hex}", call, approval)


# ---- Scenarios -------------------------------------------------------------------------------------------------------------------

def test_synchronous_failover_under_load_keeps_every_acknowledged_authorization(tmp_path, cluster):
    """Primary killed while requests are in flight; standby promoted; every acknowledged decision is on the standby, each approval
    is consumed once, and retries of the unknown outcomes resolve to a single authorization."""
    db = cluster.create_db("fo")
    primary_url = cluster.url(cluster.p_port, db)
    host = Core(tmp_path, "primary-host", db_url=primary_url, migrate=True, extra_env={"AIGOV_DB_DURABILITY": "sync"})

    acknowledged: dict[str, str] = {}  # event_id -> approval, for 200 with an authorization
    for _ in range(10):
        approval, call = _new_approval(primary_url)
        ev = _event(approval, call)
        status, body = _post(host, ev)
        assert status == 200 and _authorization(body), (status, body)
        acknowledged[ev["event_id"]] = approval
    cluster.wait_caught_up()

    inflight = []
    for _ in range(40):
        approval, call = _new_approval(primary_url)
        inflight.append((_event(approval, call), approval))
    cluster.wait_caught_up()

    outcomes: dict[str, object] = {}
    lock = threading.Lock()

    def worker(items):
        for ev, approval in items:
            try:
                out = _post(host, ev, timeout=15)
            except Exception as e:  # transport failure: the outcome is unknown to the client
                out = ("unknown", repr(e))
            with lock:
                outcomes[ev["event_id"]] = (out, approval)

    threads = [threading.Thread(target=worker, args=(inflight[i::4],)) for i in range(4)]
    for t in threads:
        t.start()
    time.sleep(0.4)
    cluster.kill_primary()
    for t in threads:
        t.join(timeout=120)
    host.close()

    for ev_id, (out, approval) in outcomes.items():
        if out[0] == 200 and _authorization(out[1]):
            acknowledged[ev_id] = approval

    cluster.promote()
    standby_url = cluster.url(cluster.s_port, db)
    cluster.hand_over(standby_url)
    # After failover the promoted server has no standby. Default (sync) durability refuses issuance, which is correct (see
    # test_pg_durability_dpv.py). Continuing requires the operator to choose single_node explicitly: a visible availability trade-off,
    # not zero-loss HA, until a standby is attached again.
    new_host = Core(tmp_path, "standby-host", db_url=standby_url, extra_env={"AIGOV_DB_DURABILITY": "single_node"})
    try:
        standby_events = _issued_event_ids(standby_url)
        missing = [e for e in acknowledged if e not in standby_events]
        assert not missing, f"acknowledged authorizations missing on the standby: {missing}"

        # Retry every event whose outcome was unknown: the same request must resolve to one authorization.
        for ev_obj, approval in inflight:
            ev_id = ev_obj["event_id"]
            if ev_id in acknowledged:
                continue
            status, body = _post(new_host, ev_obj)
            assert status in (200, 400), (status, body)
            if status == 200:
                acknowledged[ev_id] = approval

        for approval in set(acknowledged.values()):
            consumed, issued = _consumption_rows(standby_url, approval)
            assert consumed <= 1 and issued <= 1, (approval, consumed, issued)
        assert _chain_from_database(standby_url, TENANT) >= len(acknowledged)

        # The promoted standby keeps serving.
        approval, call = _new_approval(standby_url)
        status, body = _post(new_host, _event(approval, call))
        assert status == 200 and _authorization(body), (status, body)
    finally:
        new_host.close()


def test_standby_partition_blocks_commit_and_retry_is_exactly_once(tmp_path, cluster):
    """A synchronous standby that stops answering stalls the commit: the client gets no answer. After the partition heals, a retry of
    the same event resolves to one authorization, and the approval is consumed exactly once."""
    db = cluster.create_db("part")
    url = cluster.url(cluster.p_port, db)
    host = Core(tmp_path, "part-host", db_url=url, migrate=True, extra_env={"AIGOV_DB_DURABILITY": "sync"})
    approval, call = _new_approval(url)
    ev = _event(approval, call)

    timed_out = False
    with cluster.freeze_standby():
        try:
            _post(host, ev, timeout=5)
        except (socket.timeout, urllib.error.URLError, TimeoutError):
            timed_out = True
    assert timed_out, "a commit waiting for the synchronous standby must not be answered during the partition"

    cluster.wait_caught_up()
    status, body = _post(host, ev, timeout=60)
    assert status == 200 and _authorization(body), (status, body)
    consumed, issued = _consumption_rows(url, approval)
    assert (consumed, issued) == (1, 1), (consumed, issued)
    assert _chain_from_database(url, TENANT) >= 1
    host.close()


def test_asynchronous_primary_cannot_acknowledge_a_consumption_that_failover_could_lose(tmp_path, async_cluster):
    """Converted from a recorded violation. The durability guard refuses issuance on an asynchronous primary, so the first
    consumption is never acknowledged, and a promoted standby cannot authorize it a second time. See test_pg_durability_dpv.py."""
    db = async_cluster.create_db("async")
    url = async_cluster.url(async_cluster.p_port, db)
    host = Core(tmp_path, "async-host", db_url=url, migrate=True, extra_env={"AIGOV_DB_DURABILITY": "sync"})
    approval, call = _new_approval(url)
    async_cluster.wait_caught_up()

    first = _event(approval, call)
    # Cut the standby off: the primary's WAL sender is terminated, and the standby reconnects only after its retry interval (5 s),
    # so WAL written by the next commit is never sent. Bytes already sent before the cut are not the subject of this test.
    import psycopg

    with psycopg.connect(async_cluster.admin_url(), autocommit=True) as c:
        pids = [r[0] for r in c.execute("select pid from pg_stat_replication").fetchall()]
        for pid in pids:
            c.execute("select pg_terminate_backend(%s)", (pid,))
        print(f"EVIDENCE walsenders terminated: {len(pids)}")
    status, body = _post(host, first, timeout=30)
    assert status == 503 and "DURABILITY_UNVERIFIED" in json.dumps(body), (status, body)
    async_cluster.kill_primary()
    host.close()
    async_cluster.promote()

    standby_url = async_cluster.url(async_cluster.s_port, db)
    async_cluster.hand_over(standby_url)
    new_host = Core(tmp_path, "async-standby-host", db_url=standby_url, extra_env={"AIGOV_DB_DURABILITY": "sync"})
    try:
        # The first request was refused, so no consumption was acknowledged, and none was recorded on either server. The promoted
        # standby therefore has nothing to double-authorize: the approval is still unconsumed there.
        assert _consumption_rows(standby_url, approval) == (0, 0), _consumption_rows(standby_url, approval)
        # Under sync durability the promoted server (no standby) refuses rather than acknowledging unreplicated work.
        status, body = _post(new_host, _event(approval, call), timeout=30)
        assert status == 503 and "DURABILITY_UNVERIFIED" in json.dumps(body), (status, body)
    finally:
        new_host.close()


@pytest.mark.xfail(strict=True, reason="OPEN, availability only: a raw database write on a promoted standby still waits for the stale "
                   "synchronous setting. Core refuses fast with DURABILITY_UNVERIFIED (test_pg_durability_dpv.py).")
def test_promoted_standby_accepts_writes_without_operator_reconfiguration(tmp_path, cluster):
    """statement_timeout does not bound the synchronous commit wait, so the write runs in a thread and is observed from outside."""
    import psycopg

    db = cluster.create_db("handover")
    url = cluster.url(cluster.p_port, db)
    Core(tmp_path, "handover-schema", db_url=url, migrate=True).close()
    cluster.wait_caught_up()
    cluster.kill_primary()
    cluster.promote()
    promoted = cluster.url(cluster.s_port, db)

    done = threading.Event()
    errors: list[str] = []

    def write() -> None:
        try:
            with psycopg.connect(promoted, autocommit=True) as c:
                c.execute("insert into ledger_heads (tenant_id, seq, head_hash) values ('hand', 0, 'GENESIS')")
        except Exception as e:  # pragma: no cover - reported below
            errors.append(repr(e))
        finally:
            done.set()

    t = threading.Thread(target=write, daemon=True)
    t.start()
    completed = done.wait(timeout=5)
    if not completed:
        # Unblock the waiting backend so the cluster can be torn down.
        with psycopg.connect(cluster.admin_url(), autocommit=True) as admin:
            admin.execute("select pg_terminate_backend(pid) from pg_stat_activity where datname = %s", (db,))
        done.wait(timeout=10)
    assert completed and not errors, (
        "the promoted standby's first write did not complete within 5 s: it still requires the synchronous standby "
        f"it was promoted from (completed={completed}, errors={errors})"
    )


@pytest.mark.xfail(strict=True, reason="OPEN, CRITICAL: the etcd fencing authority exists and is tested (test_fencing_etcd_dpv.py), but "
                   "the Core does not check it before issuing, and the authorization does not yet carry its epoch. A stale primary "
                   "whose synchronous requirement is removed can still authorize an approval already authorized on the new primary.")
def test_stale_primary_must_not_authorize_after_promotion(tmp_path, cluster):
    db = cluster.create_db("split")
    old_url = cluster.url(cluster.p_port, db)
    old_host = Core(tmp_path, "old-host", db_url=old_url, migrate=True, extra_env={"AIGOV_DB_DURABILITY": "sync"})
    approval, call = _new_approval(old_url)
    cluster.wait_caught_up()

    # Failover while the old primary is still running and still believes its synchronous standby exists.
    cluster.promote()
    new_url = cluster.url(cluster.s_port, db)
    cluster.hand_over(new_url)
    new_host = Core(tmp_path, "new-host", db_url=new_url)
    try:
        # Part A: the stale primary's commits wait for a synchronous standby that is no longer streaming from it.
        timed_out = False
        try:
            _post(old_host, _event(approval, call), timeout=5)
        except (socket.timeout, urllib.error.URLError, TimeoutError):
            timed_out = True
        assert timed_out, "stale primary answered a commit without a synchronous standby"

        # The new primary authorizes the approval once.
        status, body = _post(new_host, _event(approval, call), timeout=30)
        assert status == 200 and _authorization(body), (status, body)

        # Part B: an operator removes the synchronous requirement on the stale primary. Its stalled commit completes, and the
        # stale primary accepts new work. Count what each primary authorized for this approval.
        cluster.hand_over(old_url)
        time.sleep(3)
        _post(old_host, _event(approval, call), timeout=30)
        old_issued = _consumption_rows(old_url, approval)[1]
        new_issued = _consumption_rows(new_url, approval)[1]
        assert old_issued + new_issued <= 1, f"approval authorized on both primaries: old={old_issued} new={new_issued}"
    finally:
        old_host.close()
        new_host.close()
