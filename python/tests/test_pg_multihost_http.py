"""HTTP tests of the database-ledger mode (AIGOV_LEDGER_BACKEND=postgres).

Several independent Core processes run against ONE PostgreSQL database. Each process has its own ledger directory, and no
filesystem is shared between them: the database is the only shared state. Requires:

- AIGOV_TEST_PG_ADMIN_URL: a PostgreSQL URL that can create a disposable database (its name must contain "test");
- AIGOV_TEST_CORE_BIN (or the default release binary) built with `cargo build --release --locked`.

The tests are skipped, not passed, when those are missing.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import threading
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import pytest

from test_crash_consistency_core import free_port

AI_SYSTEM = "pg-http-system"


def _approval(event_id: str, tool_call_id: str) -> dict:
    """A human approval as the approver posts it over HTTP (full payload, as the policy requires at ingest)."""
    return {
        "event_id": event_id,
        "event_type": "human_approved",
        "ts_utc": "2026-11-26T10:00:00Z",
        "actor": "human",
        "system": "pg-http",
        "run_id": RUN,
        "payload": {"ai_system_id": AI_SYSTEM, "decision": "approve", "scope": "tool_execution",
                    "tool_call_id": tool_call_id},
    }


def _consequential(event_id: str, tool_call_id: str, approval_id: str) -> dict:
    return {
        "event_id": event_id,
        "event_type": "consequential_tool_call",
        "ts_utc": "2026-11-26T10:00:00Z",
        "actor": "agent",
        "system": "pg-http",
        "run_id": RUN,
        "payload": {"ai_system_id": AI_SYSTEM, "tool_name": TOOL, "tool_call_id": tool_call_id,
                    "approval_event_id": approval_id, "args_binding_hash": "a" * 64},
    }

REPO = Path(__file__).resolve().parents[2]
BIN = Path(os.environ.get("AIGOV_TEST_CORE_BIN", REPO / "rust" / "target" / "release" / "aigov_audit"))
ADMIN_URL = os.environ.get("AIGOV_TEST_PG_ADMIN_URL", "")
TENANT = "t1"
RUN = "run-pg-http"
TOOL = "create_file"
AGENT_KEY = "pg-agent-key"
APPROVER_KEY = "pg-approver-key"
SEED_HEX = "2929292929292929292929292929292929292929292929292929292929292929"
KEY_ID = "exe-pg"

pytestmark = pytest.mark.skipif(
    not (ADMIN_URL and BIN.exists()),
    reason="needs AIGOV_TEST_PG_ADMIN_URL and a release Core binary",
)


def _database_url(name: str) -> str:
    parts = urlsplit(ADMIN_URL)
    return urlunsplit((parts.scheme, parts.netloc, f"/{name}", parts.query, parts.fragment))


@pytest.fixture()
def database():
    """A fresh disposable database, dropped afterwards."""
    import psycopg

    name = f"aigov_mh_test_{uuid.uuid4().hex[:12]}"
    with psycopg.connect(ADMIN_URL, autocommit=True) as admin:
        admin.execute(f'create database "{name}"')
    try:
        yield _database_url(name)
    finally:
        with psycopg.connect(ADMIN_URL, autocommit=True) as admin:
            admin.execute(f'drop database if exists "{name}" with (force)')


class PgCore:
    """One Core process in database mode, with its own ledger directory."""

    def __init__(self, root: Path, db_url: str, name: str, migrate: bool) -> None:
        self.port = free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.ledger = root / name
        self.ledger.mkdir(parents=True)
        principals = {
            AGENT_KEY: {"principal": "agent:pg", "identity": "agent:pg", "role": "agent", "tenant": TENANT},
            APPROVER_KEY: {"principal": "approver:pg", "identity": "approver:pg", "role": "approver", "tenant": TENANT},
        }
        env = {k: v for k, v in os.environ.items() if k not in ("DATABASE_URL", "AIGOV_DATABASE_URL")}
        env.update({
            "AIGOV_ENVIRONMENT": "dev",
            "AIGOV_LEDGER_DIR": str(self.ledger),
            "AIGOV_API_KEYS": f"{AGENT_KEY},{APPROVER_KEY}",
            "AIGOV_API_KEYS_JSON": json.dumps({AGENT_KEY: TENANT, APPROVER_KEY: TENANT}),
            "AIGOV_PRINCIPALS_JSON": json.dumps(principals),
            "AIGOV_EXECUTION_AUTH_SIGNING_SEED_HEX": SEED_HEX,
            "AIGOV_EXECUTION_AUTH_KEY_ID": KEY_ID,
            "AIGOV_BIND": f"127.0.0.1:{self.port}",
            "AIGOV_LEDGER_BACKEND": "postgres",
            "AIGOV_DATABASE_URL": db_url,
        })
        # Migrations are an explicit operator step. One host runs them before the others start, so no two hosts race to migrate.
        if migrate:
            env["AIGOV_AUTO_MIGRATE"] = "1"
        else:
            env.pop("AIGOV_AUTO_MIGRATE", None)
        self.log = open(root / f"core-{name}.log", "w")  # noqa: SIM115
        self.proc = subprocess.Popen([str(BIN)], env=env, stdout=self.log, stderr=subprocess.STDOUT)
        deadline = time.time() + 30
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(f"Core exited at start with {self.proc.returncode}")
            try:
                if urllib.request.urlopen(self.url + "/health", timeout=2).status == 200:
                    return
            except OSError:
                time.sleep(0.2)
        raise RuntimeError("Core did not start")

    def post(self, body: dict, key: str = AGENT_KEY) -> tuple[int, dict]:
        req = urllib.request.Request(
            self.url + "/evidence",
            data=json.dumps(body).encode(),
            headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            raw = e.read()
            try:
                return e.code, json.loads(raw)
            except ValueError:
                return e.code, {"raw": raw.decode(errors="replace")}

    def close(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.log.close()


@pytest.fixture()
def hosts(tmp_path, database):
    started = [PgCore(tmp_path, database, "host-a", migrate=True)]
    started += [PgCore(tmp_path, database, n, migrate=False) for n in ("host-b", "host-c")]
    try:
        yield started
    finally:
        for h in started:
            h.close()


def _inject_approval(db_url: str, event: dict) -> None:
    """Append a human approval to the database ledger as a chained record.

    The default policy requires a full governance chain before an approval is accepted (assessment, risk review, dataset linkage).
    That chain is not what these tests measure, so the approval is written directly, the same way the file-ledger controls inject
    theirs. Every consequential call is still sent over HTTP to a Core process, and the chain is verified afterwards.
    """
    import psycopg

    event_json = json.dumps(event)
    with psycopg.connect(db_url) as conn, conn.transaction():
        conn.execute(
            "insert into ledger_heads (tenant_id, seq, head_hash) values (%s, 0, 'GENESIS') on conflict do nothing",
            (TENANT,),
        )
        seq, head = conn.execute(
            "select seq, head_hash from ledger_heads where tenant_id = %s for update", (TENANT,)
        ).fetchone()
        record_hash = hashlib.sha256(f"{head}\n{event_json}".encode()).hexdigest()
        conn.execute(
            "insert into ledger_events (tenant_id, seq, event_id, prev_hash, record_hash, event_json, event_type, run_id) "
            "values (%s, %s, %s, %s, %s, %s, %s, %s)",
            (TENANT, seq + 1, event["event_id"], head, record_hash, event_json, event["event_type"], event["run_id"]),
        )
        conn.execute(
            "update ledger_heads set seq = %s, head_hash = %s, updated_at = now() where tenant_id = %s",
            (seq + 1, record_hash, TENANT),
        )


def _chain_from_database(db_url: str, tenant: str) -> int:
    """Recompute the chain from the database alone. Returns the number of records."""
    import psycopg

    prev = "GENESIS"
    with psycopg.connect(db_url) as conn:
        rows = conn.execute(
            "select seq, prev_hash, record_hash, event_json from ledger_events where tenant_id = %s order by seq",
            (tenant,),
        ).fetchall()
    for i, (seq, prev_hash, record_hash, event_json) in enumerate(rows, start=1):
        assert seq == i, f"sequence gap at {seq}"
        assert prev_hash == prev, f"chain break at {seq}"
        expected = hashlib.sha256(f"{prev_hash}\n{event_json}".encode()).hexdigest()
        assert record_hash == expected, f"record hash mismatch at {seq}"
        prev = record_hash
    return len(rows)


def test_an_approval_recorded_on_one_host_authorizes_once_across_hosts(hosts, database):
    a, b, c = hosts
    approval = f"human_approved-{uuid.uuid4().hex}"
    call = f"call-{uuid.uuid4().hex[:8]}"
    _inject_approval(database, _approval(approval, call))

    status_b, body_b = b.post(_consequential(f"call-b-{uuid.uuid4().hex}", call, approval))
    assert status_b == 200 and body_b.get("execution_authorization"), (status_b, body_b)

    status_c, body_c = c.post(_consequential(f"call-c-{uuid.uuid4().hex}", call, approval))
    assert status_c == 400 and "approval_already_consumed" in json.dumps(body_c), (status_c, body_c)
    assert not body_c.get("execution_authorization")

    # Nothing was written to any host's filesystem: the database is the ledger.
    for h in hosts:
        assert not list(h.ledger.glob("audit_log__*.jsonl")), h.ledger
    # The approval and the one authorized call. The refused call recorded nothing.
    assert _chain_from_database(database, TENANT) == 2


def test_concurrent_consumption_across_hosts_authorizes_exactly_one(hosts, database):
    a, b, c = hosts
    approval = f"human_approved-{uuid.uuid4().hex}"
    call = f"call-{uuid.uuid4().hex[:8]}"
    _inject_approval(database, _approval(approval, call))

    results: list[tuple[int, dict]] = []
    lock = threading.Lock()
    targets = [a, b, c]

    def attempt(i: int) -> None:
        host = targets[i % 3]
        out = host.post(_consequential(f"call-race-{i}-{uuid.uuid4().hex}", call, approval))
        with lock:
            results.append(out)

    threads = [threading.Thread(target=attempt, args=(i,)) for i in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    authorized = [r for r in results if r[0] == 200 and r[1].get("execution_authorization")]
    refused = [r for r in results if r[0] == 400]
    assert len(authorized) == 1, f"authorized {len(authorized)} times: {results}"
    assert len(refused) == 11, results
    # The approval and the one authorized call. The eleven refused calls recorded nothing.
    assert _chain_from_database(database, TENANT) == 2


def test_a_database_backed_host_refuses_to_start_without_a_database_url(tmp_path):
    env = {k: v for k, v in os.environ.items() if k not in ("DATABASE_URL", "AIGOV_DATABASE_URL")}
    env.update({
        "AIGOV_ENVIRONMENT": "dev",
        "AIGOV_LEDGER_DIR": str(tmp_path),
        "AIGOV_API_KEYS": AGENT_KEY,
        "AIGOV_API_KEYS_JSON": json.dumps({AGENT_KEY: TENANT}),
        "AIGOV_BIND": f"127.0.0.1:{free_port()}",
        "AIGOV_LEDGER_BACKEND": "postgres",
    })
    proc = subprocess.run([str(BIN)], env=env, capture_output=True, text=True, timeout=30)
    assert proc.returncode != 0
    assert "AIGOV_DATABASE_URL" in (proc.stdout + proc.stderr)


def test_an_unknown_ledger_backend_refuses_to_start(tmp_path):
    env = {k: v for k, v in os.environ.items() if k not in ("DATABASE_URL", "AIGOV_DATABASE_URL")}
    env.update({
        "AIGOV_ENVIRONMENT": "dev",
        "AIGOV_LEDGER_DIR": str(tmp_path),
        "AIGOV_API_KEYS": AGENT_KEY,
        "AIGOV_API_KEYS_JSON": json.dumps({AGENT_KEY: TENANT}),
        "AIGOV_BIND": f"127.0.0.1:{free_port()}",
        "AIGOV_LEDGER_BACKEND": "postgress",
    })
    proc = subprocess.run([str(BIN)], env=env, capture_output=True, text=True, timeout=30)
    assert proc.returncode != 0
    assert "AIGOV_LEDGER_BACKEND" in (proc.stdout + proc.stderr)


def _consumption_rows(db_url: str, approval: str) -> tuple[int, int]:
    """(approval consumptions, issued authorizations) for one approval, read from the database."""
    import psycopg

    with psycopg.connect(db_url) as conn:
        consumed = conn.execute(
            "select count(*) from approval_consumptions where tenant_id = %s and approval_event_id = %s",
            (TENANT, approval),
        ).fetchone()[0]
        issued = conn.execute(
            "select count(*) from issued_authorizations i join ledger_events e "
            "on e.tenant_id = i.tenant_id and e.event_id = i.event_id "
            "where i.tenant_id = %s and e.event_json like %s",
            (TENANT, f'%"approval_event_id":"{approval}"%'),
        ).fetchone()[0]
    return consumed, issued


def test_a_host_killed_mid_consumption_cannot_leave_a_second_authorization(hosts, database):
    """Kill one host with SIGKILL while calls are in flight across all three.

    Whatever the killed host had not committed is rolled back by the database. Whatever it had committed stands, and no other
    host may consume the approval again. The result is at most one authorization, and the database agrees with what the clients
    were told.
    """
    a, b, c = hosts
    approval = f"human_approved-{uuid.uuid4().hex}"
    call = f"call-{uuid.uuid4().hex[:8]}"
    _inject_approval(database, _approval(approval, call))

    results: list[tuple[int, dict] | None] = []
    lock = threading.Lock()
    targets = [a, b, c]

    def attempt(i: int) -> None:
        host = targets[i % 3]
        try:
            out = host.post(_consequential(f"call-kill-{i}-{uuid.uuid4().hex}", call, approval))
        except OSError:
            out = None  # the connection to the killed host was reset; the outcome is unknown to the client
        with lock:
            results.append(out)

    threads = [threading.Thread(target=attempt, args=(i,)) for i in range(18)]
    for t in threads:
        t.start()
    time.sleep(0.05)
    b.proc.kill()
    for t in threads:
        t.join()

    told_authorized = [r for r in results if r and r[0] == 200 and r[1].get("execution_authorization")]
    consumed, issued = _consumption_rows(database, approval)
    assert len(told_authorized) <= 1, results
    assert consumed <= 1, f"the approval was consumed {consumed} times"
    assert issued <= 1, f"{issued} authorizations were issued"
    # A client told "authorized" must find that authorization in the database; the database never holds one the client was not
    # able to receive while the approval is consumed.
    assert issued == consumed
    assert len(told_authorized) <= issued
    _chain_from_database(database, TENANT)
