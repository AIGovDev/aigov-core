"""PostgreSQL replication, failover, fencing and partitions under the database-backed Core.

Each test builds its own PostgreSQL 16 cluster (one primary, one streaming standby) under pytest's tmp_path, using the server binaries
named by DPV_PG_BIN, and removes it afterwards. Nothing here touches a shared or staging database. The admin connection is the
session-owned primary, and every test database name is checked by pg_guard before it is created.

Requires:  DPV_PG_BIN=<dir with initdb, pg_ctl, pg_basebackup>   and a release Core binary (AIGOV_TEST_CORE_BIN or rust/target/release).
Skipped otherwise.

Historical note: the violations recorded in earlier passes are now passing regression tests (no strict xfail markers remain).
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
from pg_readiness import reserve_port, start_server
from test_crash_consistency_core import free_port
from test_fencing_core_dpv import quorum  # noqa: F401  (fixture: the etcd quorum)
from test_pg_multihost_http import (
    AGENT_KEY,
    RUN,
    TENANT,
    Core,
    _approval,
    _authorization,
    _assert_duplicate_ack,
    _chain_from_database,
    _committed_record_hash,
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

    def __init__(self, root: Path, *, sync: bool, hints: bool = False) -> None:
        self.root = root
        self.p_dir = root / "primary"
        self.s_dir = root / "standby"
        self.p_port = reserve_port()
        self.s_port = reserve_port()
        self.standby_name = "standby_sync" if sync else "standby_async"
        self.env = {**os.environ, "LC_ALL": "C", "LANG": "C"}
        self._run("initdb", "-D", str(self.p_dir), "-U", USER, "--auth=trust", "-E", "UTF8")
        with open(self.p_dir / "postgresql.conf", "a") as f:
            f.write(
                f"port = {self.p_port}\nlisten_addresses = '127.0.0.1'\nunix_socket_directories = ''\n"
                "wal_level = replica\nmax_wal_senders = 10\nmax_replication_slots = 10\nhot_standby = on\n"
                "synchronous_commit = on\nfsync = on\n" + ("wal_log_hints = on\nwal_keep_size = 256MB\n" if hints else "")
            )
            if sync:
                f.write(f"synchronous_standby_names = 'FIRST 1 ({self.standby_name})'\n")
        with open(self.p_dir / "pg_hba.conf", "a") as f:
            f.write("host replication dpvadmin 127.0.0.1/32 trust\nhost all all 127.0.0.1/32 trust\n")
        start_server(BIN_DIR, self.p_dir, root / "primary.log", self.p_port, self.env)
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
        start_server(BIN_DIR, self.s_dir, root / "standby.log", self.s_port, self.env)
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







def test_promoted_standby_accepts_writes_once_the_promotion_procedure_clears_the_stale_setting(tmp_path, cluster):
    """Promotion procedure: the promoted server has no standby, so the stale synchronous setting is cleared as an explicit step. Raw
    writes then complete. The Core does not issue on that server in sync mode (test_pg_durability_dpv.py), so the write path is open for
    maintenance and the issuance path stays guarded."""
    import psycopg

    db = cluster.create_db("handover")
    url = cluster.url(cluster.p_port, db)
    Core(tmp_path, "handover-schema", db_url=url, migrate=True).close()
    cluster.wait_caught_up()
    cluster.kill_primary()
    cluster.promote()
    promoted = cluster.url(cluster.s_port, db)
    cluster.hand_over(promoted)  # promotion procedure: clear the setting that named the former standby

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


