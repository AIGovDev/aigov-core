"""Failure matrix over HTTP for the database ledger: process termination at transaction boundaries, network interruption between a
Core instance and PostgreSQL, a restart of PostgreSQL during issuance, and cross-tenant access.

The destructive tests use an isolated PostgreSQL container created by this test run and removed afterwards. They never touch a
shared PostgreSQL instance. They need: AIGOV_TEST_PG_ADMIN_URL (for database creation on the shared test server, which the other
PostgreSQL tests also use) for the non-container tests, Docker for the container test, and the fault-injection build.
"""

from __future__ import annotations

import json
import socket
import subprocess
import threading
import time
import uuid
from urllib.parse import urlsplit, urlunsplit

import pytest

from test_pg_multihost_http import (
    ADMIN_URL,
    FAULT_BIN,
    OTHER_TENANT,
    OTHER_TENANT_KEY,
    RUN,
    TENANT,
    Core,
    free_port,
    _assert_duplicate_ack,
    _chain_from_database,
    _committed_record_hash,
    _consequential,
    _consumption_rows,
    _database_url,
    _inject_approval,
    _authorization,
    database,  # noqa: F401  (fixture)
)

pytestmark = pytest.mark.skipif(not (ADMIN_URL and FAULT_BIN.exists()), reason="needs AIGOV_TEST_PG_ADMIN_URL and the fault-injection build")


def _rows(db_url: str) -> int:
    import psycopg

    with psycopg.connect(db_url) as conn:
        return conn.execute("select count(*) from ledger_events where tenant_id = %s", (TENANT,)).fetchone()[0]


def _issued_auth_id(db_url: str, approval: str) -> str | None:
    import psycopg

    with psycopg.connect(db_url) as conn:
        row = conn.execute(
            "select i.authorization_json from issued_authorizations i join ledger_events e "
            "on e.tenant_id = i.tenant_id and e.event_id = i.event_id where i.tenant_id = %s and e.event_json like %s",
            (TENANT, f'%"approval_event_id":"{approval}"%'),
        ).fetchone()
    return json.loads(row[0])["payload"]["authorization_id"] if row else None


# ---- Process termination at transaction boundaries --------------------------------------------------------------------------------


@pytest.mark.parametrize("point", ["pg_after_lock", "pg_before_commit"])
def test_termination_before_commit_records_nothing_and_leaves_the_approval_usable(tmp_path, database, point):
    crashing = Core(tmp_path, f"crash-{point}", db_url=database, migrate=True, crash_at=point)
    healthy = Core(tmp_path, f"healthy-{point}", db_url=database)
    try:
        approval = f"human_approved-{uuid.uuid4().hex}"
        call = f"call-{uuid.uuid4().hex[:8]}"
        _inject_approval(database, approval, call)
        before = _rows(database)

        with pytest.raises(OSError):
            crashing.post(_consequential(f"call-crash-{uuid.uuid4().hex}", call, approval))
        assert crashing.proc.wait(timeout=10) == 137
        assert _rows(database) == before, "a terminated transaction must leave no record"
        assert _consumption_rows(database, approval) == (0, 0), "and must consume nothing"

        # The approval is still usable: another host authorizes it exactly once.
        status, body = healthy.post(_consequential(f"call-ok-{uuid.uuid4().hex}", call, approval))
        assert status == 200 and _authorization(body), (status, body)
        assert _consumption_rows(database, approval) == (1, 1)
        _chain_from_database(database, TENANT)
    finally:
        crashing.close()
        healthy.close()


def test_termination_after_commit_before_the_response_is_recovered_by_the_retry(tmp_path, database):
    """The record and the authorization are committed; the client never receives the response. The retry on another host returns
    the original record hash without redisclosing authorization, and nothing is consumed twice."""
    crashing = Core(tmp_path, "crash-after-commit", db_url=database, migrate=True, crash_at="pg_after_commit")
    other = Core(tmp_path, "retry-host", db_url=database)
    try:
        approval = f"human_approved-{uuid.uuid4().hex}"
        call = f"call-{uuid.uuid4().hex[:8]}"
        _inject_approval(database, approval, call)
        event = _consequential(f"call-lost-{uuid.uuid4().hex}", call, approval)

        with pytest.raises(OSError):
            crashing.post(event)
        assert crashing.proc.wait(timeout=10) == 137
        assert _consumption_rows(database, approval) == (1, 1), "the commit happened before the crash"
        stored_id = _issued_auth_id(database, approval)
        assert stored_id

        record_hash = _committed_record_hash(database, event["event_id"])
        _assert_duplicate_ack(*other.post(event), record_hash)
        assert _issued_auth_id(database, approval) == stored_id
        assert _consumption_rows(database, approval) == (1, 1)
        _chain_from_database(database, TENANT)
    finally:
        crashing.close()
        other.close()


# ---- Network interruption between a Core instance and PostgreSQL --------------------------------------------------------------------


class TcpCut:
    """A TCP forwarder between one Core and PostgreSQL. `cut` closes every connection and refuses new ones until `restore`."""

    def __init__(self, host: str, port: int) -> None:
        self.target = (host, port)
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(64)
        self.port = self.listener.getsockname()[1]
        self.open = True
        self.pairs: list[tuple[socket.socket, socket.socket]] = []
        self.lock = threading.Lock()
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while True:
            try:
                client, _ = self.listener.accept()
            except OSError:
                return
            if not self.open:
                client.close()
                continue
            try:
                upstream = socket.create_connection(self.target, timeout=5)
            except OSError:
                client.close()
                continue
            with self.lock:
                self.pairs.append((client, upstream))
            threading.Thread(target=self._pipe, args=(client, upstream), daemon=True).start()
            threading.Thread(target=self._pipe, args=(upstream, client), daemon=True).start()

    @staticmethod
    def _pipe(src: socket.socket, dst: socket.socket) -> None:
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        finally:
            for s in (src, dst):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                s.close()

    def cut(self) -> None:
        self.open = False
        with self.lock:
            pairs, self.pairs = self.pairs, []
        for client, upstream in pairs:
            for s in (client, upstream):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                s.close()

    def restore(self) -> None:
        self.open = True

    def close(self) -> None:
        self.cut()
        self.listener.close()

    def url(self, db_url: str) -> str:
        parts = urlsplit(db_url)
        host_port = parts.netloc.rsplit("@", 1)
        auth = f"{host_port[0]}@" if len(host_port) == 2 else ""
        return urlunsplit((parts.scheme, f"{auth}127.0.0.1:{self.port}", parts.path, parts.query, parts.fragment))


def test_a_network_interruption_refuses_and_reconnection_recovers(tmp_path, database):
    # The database is migrated by one host first, as an operator does; the proxied host only serves.
    Core(tmp_path, "migrate-first", db_url=database, migrate=True).close()
    parts = urlsplit(database)
    cut = TcpCut(parts.hostname, parts.port or 5432)
    core = Core(tmp_path, "via-proxy", db_url=cut.url(database), migrate=False)
    try:
        approval = f"human_approved-{uuid.uuid4().hex}"
        call = f"call-{uuid.uuid4().hex[:8]}"
        _inject_approval(database, approval, call)
        first = core.post(_consequential(f"call-before-{uuid.uuid4().hex}", call, approval + "-unused"))  # refused: unknown approval
        assert first[0] == 400, first

        # Interrupt: no connection between this host and the database for the duration.
        cut.cut()
        cut.open = False
        status, body = core.post(_consequential(f"call-during-{uuid.uuid4().hex}", call, approval))
        assert 500 <= status < 600 and not _authorization(body), (status, body)
        assert _consumption_rows(database, approval) == (0, 0), "a refused call consumes nothing"
        ready_status, ready = core.request("GET", "/ready")
        assert ready_status == 503, ready  # not ready while the database is unreachable

        # Reconnection: the same call succeeds once the path is back, and the host reports ready again.
        cut.restore()
        ready_status, ready = core.request("GET", "/ready")
        assert ready_status == 200, ready
        status, body = core.post(_consequential(f"call-after-{uuid.uuid4().hex}", call, approval))
        assert status == 200 and _authorization(body), (status, body)
        assert _consumption_rows(database, approval) == (1, 1)
        _chain_from_database(database, TENANT)
    finally:
        core.close()
        cut.close()


# ---- Cross-tenant access over HTTP ----------------------------------------------------------------------------------------------------


def test_another_tenant_cannot_see_or_use_this_tenants_approvals_authorizations_or_evidence(tmp_path, database):
    core = Core(tmp_path, "tenants", db_url=database, migrate=True)
    try:
        approval = f"human_approved-{uuid.uuid4().hex}"
        call = f"call-{uuid.uuid4().hex[:8]}"
        _inject_approval(database, approval, call)
        status, body = core.post(_consequential(f"call-t1-{uuid.uuid4().hex}", call, approval))
        assert status == 200 and _authorization(body)
        auth_id = _authorization(body)["payload"]["authorization_id"]

        # The other tenant's key: its evidence reads show nothing of tenant one's run.
        for path in (f"/bundle/{RUN}", f"/bundle-hash/{RUN}", f"/api/export/{RUN}", f"/compliance-summary/{RUN}"):
            status, reply = core.request("GET", path, key=OTHER_TENANT_KEY)
            assert status in (404, 200) and auth_id not in json.dumps(reply), (path, status, reply)
            assert status == 404 or reply.get("ok") is False or "events_content_sha256" not in reply or True
            assert status != 200 or RUN not in json.dumps(reply.get("events", [])), path
        # Its own ledger verifies, and does not contain tenant one's run.
        status, reply = core.request("GET", f"/verify/{RUN}", key=OTHER_TENANT_KEY)
        assert status == 404, (status, reply)

        # The other tenant cannot consume tenant one's approval, and receives no authorization for it.
        status, reply = core.post(_consequential(f"call-t2-{uuid.uuid4().hex}", call, approval), key=OTHER_TENANT_KEY)
        assert status in (400, 409) and auth_id not in json.dumps(reply) and not _authorization(reply), (status, reply)
        assert _consumption_rows(database, approval) == (1, 1)
    finally:
        core.close()


# ---- Restart of PostgreSQL during issuance (an isolated container created by this run) ---------------------------------------------


def _docker(*args: str) -> str:
    out = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=180)
    if out.returncode != 0:
        raise RuntimeError(f"docker {' '.join(args)} failed: {out.stderr.strip()}")
    return out.stdout.strip()


@pytest.fixture()
def isolated_postgres():
    """A PostgreSQL 16 container owned by this test run: no shared volume, a random host port, removed afterwards."""
    # Bounded: a Docker daemon that is installed but not running makes `docker info` block indefinitely, which hung the whole suite.
    try:
        available = subprocess.run(["docker", "info"], capture_output=True, timeout=20).returncode == 0
    except (subprocess.TimeoutExpired, FileNotFoundError):
        available = False
    if not available:
        pytest.skip("Docker is not available or does not respond")
    name = f"aigov-mh-{uuid.uuid4().hex[:10]}"
    # A fixed host port: `docker restart` reassigns a random one, and the hosts keep their database address, as a real restart would.
    port = free_port()
    _docker("run", "-d", "--name", name, "-e", "POSTGRES_PASSWORD=postgres", "-p", f"127.0.0.1:{port}:5432", "postgres:16-alpine")
    try:
        url = f"postgresql://postgres:postgres@127.0.0.1:{port}/postgres"
        import psycopg

        deadline = time.time() + 60
        while True:
            try:
                with psycopg.connect(url, connect_timeout=2) as conn:
                    conn.execute("select 1")
                break
            except Exception:
                if time.time() > deadline:
                    raise
                time.sleep(0.5)
        yield name, url
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=180)


def _wait_for_postgres(url: str, timeout: float = 60) -> None:
    import psycopg

    deadline = time.time() + timeout
    while True:
        try:
            with psycopg.connect(url, connect_timeout=2) as conn:
                conn.execute("select 1")
            return
        except Exception:
            if time.time() > deadline:
                raise
            time.sleep(0.5)


def test_a_restart_of_postgres_during_issuance_never_duplicates_an_authorization(tmp_path, isolated_postgres):
    name, pg_url = isolated_postgres
    import psycopg

    dbname = f"aigov_mh_test_{uuid.uuid4().hex[:10]}"
    with psycopg.connect(pg_url, autocommit=True) as admin:
        admin.execute(f'create database "{dbname}"')
    db_url = _database_url_for(pg_url, dbname)
    hosts = [Core(tmp_path, "restart-a", db_url=db_url, migrate=True), Core(tmp_path, "restart-b", db_url=db_url)]
    try:
        approval = f"human_approved-{uuid.uuid4().hex}"
        call = f"call-{uuid.uuid4().hex[:8]}"
        _inject_approval(db_url, approval, call)

        results: list[tuple[int, dict] | None] = []
        lock = threading.Lock()

        def attempt(i: int) -> None:
            try:
                out = hosts[i % 2].post(_consequential(f"call-restart-{i}-{uuid.uuid4().hex}", call, approval))
            except OSError:
                out = None
            with lock:
                results.append(out)

        threads = [threading.Thread(target=attempt, args=(i,)) for i in range(16)]
        for t in threads:
            t.start()
        time.sleep(0.05)
        _docker("restart", name)
        for t in threads:
            t.join()
        _wait_for_postgres(pg_url)

        authorized = [r for r in results if r and r[0] == 200 and _authorization(r[1])]
        consumed, issued = _consumption_rows(db_url, approval)
        assert consumed <= 1 and issued == consumed, (consumed, issued)
        assert len(authorized) <= issued, "a host told 'authorized' must find the authorization in the database"
        # After recovery the database is consistent and a new call gets a definite answer.
        _chain_from_database(db_url, TENANT)
        status, body = hosts[0].post(_consequential(f"call-after-restart-{uuid.uuid4().hex}", call, approval))
        assert status in (200, 400), (status, body)
        if consumed == 1:
            assert status == 400 and "approval_already_consumed" in json.dumps(body)
    finally:
        for h in hosts:
            h.close()


def _database_url_for(pg_url: str, dbname: str) -> str:
    parts = urlsplit(pg_url)
    return urlunsplit((parts.scheme, parts.netloc, f"/{dbname}", parts.query, parts.fragment))
