"""HTTP tests of the database-ledger mode (AIGOV_LEDGER_BACKEND=postgres), and of its comparison with the file mode.

Several independent Core processes run against ONE PostgreSQL database. Each process has its own ledger directory, and no filesystem
is shared between them: the database is the only shared state. Requires:

- AIGOV_TEST_PG_ADMIN_URL: a PostgreSQL URL that can create a disposable database (its name must contain "test");
- AIGOV_TEST_CORE_BIN: a release binary built with `cargo build --release --locked`. Clock-skew tests also need the
  fault-injection build (AIGOV_TEST_FAULT_CORE_BIN), since the skew knob is compiled only there.

The tests are skipped, not passed, when those are missing.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import threading
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import pytest

from _hybrid_core_env import write_material

from test_crash_consistency_core import _append_injected, _drop_sidecars, free_port

REPO = Path(__file__).resolve().parents[2]
BIN = Path(os.environ.get("AIGOV_TEST_CORE_BIN", REPO / "rust" / "target" / "release" / "aigov_audit"))
FAULT_BIN = Path(os.environ.get("AIGOV_TEST_FAULT_CORE_BIN", REPO / "target-fault" / "release" / "aigov_audit"))
ADMIN_URL = os.environ.get("AIGOV_TEST_PG_ADMIN_URL", "")
TENANT = "t1"
OTHER_TENANT = "t2"
RUN = "run-pg-http"
TOOL = "create_file"
AI_SYSTEM = "pg-http-system"
AGENT_KEY = "pg-agent-key"
AGENT_B_KEY = "pg-agent-b-key"
APPROVER_KEY = "pg-approver-key"
EXECUTOR_KEY = "pg-executor-key"
OTHER_TENANT_KEY = "pg-tenant-b-key"
SEED_HEX = "2929292929292929292929292929292929292929292929292929292929292929"
KEY_ID = "exe-pg"

pytestmark = pytest.mark.skipif(not (ADMIN_URL and BIN.exists()), reason="needs AIGOV_TEST_PG_ADMIN_URL and a release Core binary")


def _database_url(name: str) -> str:
    parts = urlsplit(ADMIN_URL)
    return urlunsplit((parts.scheme, parts.netloc, f"/{name}", parts.query, parts.fragment))


@pytest.fixture()
def database():
    """A fresh disposable database owned by this run, dropped afterwards. Refused unless the admin server passes pg_guard."""
    if not ADMIN_URL:
        pytest.skip("needs AIGOV_TEST_PG_ADMIN_URL")
    import psycopg

    import pg_guard

    pg_guard.check_admin_url(ADMIN_URL)
    name = pg_guard.new_database_name(pg_guard.owner_id(), "mh")
    with psycopg.connect(ADMIN_URL, autocommit=True) as admin:
        admin.execute(f'create database "{name}"')
    try:
        yield _database_url(name)
    finally:
        with psycopg.connect(ADMIN_URL, autocommit=True) as admin:
            admin.execute(f'drop database if exists "{name}" with (force)')


def _approval(event_id: str, tool_call_id: str) -> dict:
    """A human approval (full payload, as the policy requires at ingest)."""
    return {
        "event_id": event_id,
        "event_type": "human_approved",
        "ts_utc": "2026-11-26T10:00:00Z",
        "actor": "human",
        "system": "pg-http",
        "run_id": RUN,
        "payload": {"ai_system_id": AI_SYSTEM, "decision": "approve", "scope": "tool_execution", "tool_call_id": tool_call_id},
    }


def _consequential(event_id: str, tool_call_id: str, approval_id: str, tool: str = TOOL, run: str = RUN) -> dict:
    return {
        "event_id": event_id,
        "event_type": "consequential_tool_call",
        "ts_utc": "2026-11-26T10:00:00Z",
        "actor": "agent",
        "system": "pg-http",
        "run_id": run,
        "payload": {
            "ai_system_id": AI_SYSTEM,
            "tool_name": tool,
            "tool_call_id": tool_call_id,
            "approval_event_id": approval_id,
            "args_binding_hash": "a" * 64,
        },
    }


class Core:
    """One Core process. backend "postgres" shares the database; "filesystem" uses only its ledger directory."""

    def __init__(self, root: Path, name: str, *, db_url: str | None = None, ttl: int = 60, skew: int | None = None,
                 migrate: bool = False, crash_at: str | None = None, extra_env: dict | None = None,
                 anchor_url: str | None = None) -> None:
        # ``anchor_url`` is the database that anchors the trust manifest. It is separate from the ledger backend: a host with the
        # filesystem ledger still anchors its trust in the deployment database.
        self.port = free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.ledger = root / name
        self.ledger.mkdir(parents=True, exist_ok=True)
        principals = {
            AGENT_KEY: {"principal": "agent:pg", "identity": "agent:pg", "role": "agent", "tenant": TENANT},
            AGENT_B_KEY: {"principal": "agent:b", "identity": "agent:b", "role": "agent", "tenant": TENANT},
            APPROVER_KEY: {"principal": "approver:pg", "identity": "approver:pg", "role": "approver", "tenant": TENANT},
            EXECUTOR_KEY: {"principal": "executor:pg", "identity": "executor:pg", "role": "executor", "tenant": TENANT},
            OTHER_TENANT_KEY: {"principal": "agent:tb", "identity": "agent:tb", "role": "agent", "tenant": OTHER_TENANT},
        }
        keys = {k: (OTHER_TENANT if k == OTHER_TENANT_KEY else TENANT) for k in principals}
        env = {k: v for k, v in os.environ.items() if k not in ("DATABASE_URL", "AIGOV_DATABASE_URL", "AIGOV_AUTO_MIGRATE")}
        env.update({
            "AIGOV_ENVIRONMENT": "dev",
            "AIGOV_LEDGER_DIR": str(self.ledger),
            "AIGOV_API_KEYS": ",".join(keys),
            "AIGOV_API_KEYS_JSON": json.dumps(keys),
            "AIGOV_PRINCIPALS_JSON": json.dumps(principals),
            **write_material(self.ledger.parent / "hybrid", [TENANT, OTHER_TENANT], db_url or anchor_url),
            "AIGOV_AUTHORIZATION_TTL_SECONDS": str(ttl),
            "AIGOV_BIND": "127.0.0.1:0",
            # Standalone test databases have no synchronous standby. The durability guard is tested separately with
            # explicit modes (test_pg_durability_dpv.py); everything else opts in to single_node here.
            "AIGOV_DB_DURABILITY": "single_node",
        })
        binary = BIN
        if db_url is not None:
            env["AIGOV_LEDGER_BACKEND"] = "postgres"
            env["AIGOV_DATABASE_URL"] = db_url
            # One host migrates before the others start: no two hosts race to migrate.
        # A host that anchors its trust manifest in a database needs the schema too (anchor_url), so migrate applies either way.
        if migrate:
            env["AIGOV_AUTO_MIGRATE"] = "1"
        if skew is not None:
            if not FAULT_BIN.exists():
                pytest.skip("clock-skew tests need the fault-injection build (AIGOV_TEST_FAULT_CORE_BIN)")
            binary = FAULT_BIN
            env["AIGOV_TEST_CLOCK_SKEW_SECONDS"] = str(skew)
        for key, value in (extra_env or {}).items():
            if value is None:
                env.pop(key, None)
            else:
                env[key] = value
        if crash_at is not None:
            if not FAULT_BIN.exists():
                pytest.skip("crash-point tests need the fault-injection build (AIGOV_TEST_FAULT_CORE_BIN)")
            binary = FAULT_BIN
            env["AIGOV_TEST_FAULT_INJECTION"] = "1"
            env["AIGOV_TEST_CRASH_AT"] = crash_at
        # The Core binds port 0: the system assigns a free port at bind time, so no port is reserved and released beforehand
        # (free_port() had that window, and concurrent invocations could take the port). The Core logs the address it bound,
        # and that is read from its log. A start that fails for any other reason is raised.
        self.log = open(root / f"core-{name}.log", "w")  # noqa: SIM115
        self.proc = subprocess.Popen([str(binary)], env=env, stdout=self.log, stderr=subprocess.STDOUT)
        deadline = time.time() + 30
        while time.time() < deadline:
            if self.proc.poll() is not None:
                self.log.close()
                raise RuntimeError(f"Core exited at start with {self.proc.returncode}: "
                                   f"{(root / f'core-{name}.log').read_text(errors='replace')[-600:]}")
            text = (root / f"core-{name}.log").read_text(errors="replace")
            match = re.search(r"aigov listening on http://127\.0\.0\.1:(\d+)", text)
            if match:
                self.port = int(match.group(1))
                self.url = f"http://127.0.0.1:{self.port}"
                if urllib.request.urlopen(self.url + "/health", timeout=2).status == 200:
                    return
            time.sleep(0.2)
        raise RuntimeError("Core did not start within 30 s")

    def request(self, method: str, path: str, body: dict | None = None, key: str = AGENT_KEY) -> tuple[int, dict]:
        data = json.dumps(body).encode() if body is not None else None
        headers = {"Authorization": f"Bearer {key}"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self.url + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            raw = e.read()
            try:
                return e.code, json.loads(raw)
            except ValueError:
                return e.code, {"raw": raw.decode(errors="replace")}

    def post(self, body: dict, key: str = AGENT_KEY) -> tuple[int, dict]:
        return self.request("POST", "/evidence", body, key)

    def close(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.log.close()


def _db_now(db_url: str):
    import psycopg

    with psycopg.connect(db_url) as conn:
        return conn.execute("select clock_timestamp()").fetchone()[0]


def _inject_event(db_url: str, event: dict) -> None:
    """Append an event to the database ledger as a chained record.

    The default policy requires a governance chain before an approval is accepted (assessment, risk review, dataset linkage). Those
    tests measure something else, so the approval and the revocation are written directly, as the file-ledger controls write theirs.
    Consequential calls are always sent over HTTP.
    """
    import psycopg

    event_json = json.dumps(event)
    with psycopg.connect(db_url) as conn, conn.transaction():
        conn.execute("insert into ledger_heads (tenant_id, seq, head_hash) values (%s, 0, 'GENESIS') on conflict do nothing", (TENANT,))
        seq, head = conn.execute("select seq, head_hash from ledger_heads where tenant_id = %s for update", (TENANT,)).fetchone()
        record_hash = hashlib.sha256(f"{head}\n{event_json}".encode()).hexdigest()
        conn.execute(
            "insert into ledger_events (tenant_id, seq, event_id, prev_hash, record_hash, event_json, event_type, run_id) "
            "values (%s, %s, %s, %s, %s, %s, %s, %s)",
            (TENANT, seq + 1, event["event_id"], head, record_hash, event_json, event["event_type"], event["run_id"]),
        )
        conn.execute("update ledger_heads set seq = %s, head_hash = %s, updated_at = now() where tenant_id = %s", (seq + 1, record_hash, TENANT))


def _inject_approval(db_url: str, approval: str, call: str) -> None:
    _inject_event(db_url, _approval(approval, call))


def _revocation(event_id: str, approval: str) -> dict:
    return {
        "event_id": event_id,
        "event_type": "human_approval_revoked",
        "ts_utc": "2026-11-26T10:05:00Z",
        "actor": "human",
        "system": "pg-http",
        "run_id": RUN,
        "payload": {"ai_system_id": AI_SYSTEM, "approval_event_id": approval, "reason": "withdrawn"},
    }


def _chain_from_database(db_url: str, tenant: str) -> int:
    """Recompute the chain from the database alone. Returns the number of records."""
    import psycopg

    prev = "GENESIS"
    with psycopg.connect(db_url) as conn:
        rows = conn.execute(
            "select seq, prev_hash, record_hash, event_json from ledger_events where tenant_id = %s order by seq", (tenant,)
        ).fetchall()
    for i, (seq, prev_hash, record_hash, event_json) in enumerate(rows, start=1):
        assert seq == i, f"sequence gap at {seq}"
        assert prev_hash == prev, f"chain break at {seq}"
        assert record_hash == hashlib.sha256(f"{prev_hash}\n{event_json}".encode()).hexdigest(), f"record hash mismatch at {seq}"
        prev = record_hash
    return len(rows)


def _committed_record_hash(db_url: str, event_id: str) -> str:
    """Read the specific committed record independently of the HTTP reply."""
    import psycopg

    with psycopg.connect(db_url) as conn:
        row = conn.execute(
            "select record_hash from ledger_events where tenant_id = %s and event_id = %s",
            (TENANT, event_id),
        ).fetchone()
    assert row is not None, event_id
    return row[0]


def _assert_duplicate_ack(status: int, reply: dict, expected_hash: str) -> None:
    """A duplicate acknowledges historical evidence, not permission to execute."""
    assert status == 200 and reply.get("duplicate") is True, (status, reply)
    assert reply.get("record_hash") == expected_hash, reply
    assert "execution_authorization" not in reply, reply


def _consumption_rows(db_url: str, approval: str) -> tuple[int, int]:
    import psycopg

    with psycopg.connect(db_url) as conn:
        consumed = conn.execute(
            "select count(*) from approval_consumptions where tenant_id = %s and approval_event_id = %s", (TENANT, approval)
        ).fetchone()[0]
        issued = conn.execute(
            "select count(*) from issued_authorizations i join ledger_events e on e.tenant_id = i.tenant_id and e.event_id = i.event_id "
            "where i.tenant_id = %s and e.event_json like %s",
            (TENANT, f'%"approval_event_id":"{approval}"%'),
        ).fetchone()[0]
    return consumed, issued


def _authorization(body: dict) -> dict | None:
    """The signed envelope (payload and signature), or None."""
    return body.get("execution_authorization")


def _claims(body: dict) -> dict:
    """The authorization payload that an executor reads (its authorization_id, issue time, and expiry)."""
    return _authorization(body)["payload"]


@pytest.fixture()
def hosts(tmp_path, database):
    started = [Core(tmp_path, "host-a", db_url=database, migrate=True)]
    started += [Core(tmp_path, n, db_url=database) for n in ("host-b", "host-c")]
    try:
        yield started
    finally:
        for h in started:
            h.close()


# ---- Consumption across hosts, and the race ---------------------------------------------------------------------------------------


def test_an_approval_recorded_on_one_host_authorizes_once_across_hosts(hosts, database):
    a, b, c = hosts
    approval = f"human_approved-{uuid.uuid4().hex}"
    call = f"call-{uuid.uuid4().hex[:8]}"
    _inject_approval(database, approval, call)

    status_b, body_b = b.post(_consequential(f"call-b-{uuid.uuid4().hex}", call, approval))
    assert status_b == 200 and _authorization(body_b), (status_b, body_b)

    status_c, body_c = c.post(_consequential(f"call-c-{uuid.uuid4().hex}", call, approval))
    assert status_c == 400 and "approval_already_consumed" in json.dumps(body_c), (status_c, body_c)
    assert not _authorization(body_c)

    for h in hosts:
        assert not list(h.ledger.glob("audit_log__*.jsonl")), h.ledger
    assert _chain_from_database(database, TENANT) == 2


def test_concurrent_consumption_across_hosts_authorizes_exactly_one(hosts, database):
    a, b, c = hosts
    approval = f"human_approved-{uuid.uuid4().hex}"
    call = f"call-{uuid.uuid4().hex[:8]}"
    _inject_approval(database, approval, call)

    results: list[tuple[int, dict]] = []
    lock = threading.Lock()
    targets = [a, b, c]

    def attempt(i: int) -> None:
        out = targets[i % 3].post(_consequential(f"call-race-{i}-{uuid.uuid4().hex}", call, approval))
        with lock:
            results.append(out)

    threads = [threading.Thread(target=attempt, args=(i,)) for i in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    authorized = [r for r in results if r[0] == 200 and _authorization(r[1])]
    assert len(authorized) == 1, f"authorized {len(authorized)} times: {results}"
    assert len([r for r in results if r[0] == 400]) == 11, results
    assert _chain_from_database(database, TENANT) == 2


def test_a_host_killed_mid_consumption_cannot_leave_a_second_authorization(hosts, database):
    """Kill one host with SIGKILL while calls are in flight across all three. At most one authorization exists, the database agrees
    with the clients, and the chain verifies."""
    a, b, c = hosts
    approval = f"human_approved-{uuid.uuid4().hex}"
    call = f"call-{uuid.uuid4().hex[:8]}"
    _inject_approval(database, approval, call)

    results: list[tuple[int, dict] | None] = []
    lock = threading.Lock()
    targets = [a, b, c]

    def attempt(i: int) -> None:
        try:
            out = targets[i % 3].post(_consequential(f"call-kill-{i}-{uuid.uuid4().hex}", call, approval))
        except OSError:
            out = None  # the connection to the killed host was reset: the outcome is unknown to the client
        with lock:
            results.append(out)

    threads = [threading.Thread(target=attempt, args=(i,)) for i in range(18)]
    for t in threads:
        t.start()
    time.sleep(0.05)
    b.proc.kill()
    for t in threads:
        t.join()

    told_authorized = [r for r in results if r and r[0] == 200 and _authorization(r[1])]
    consumed, issued = _consumption_rows(database, approval)
    assert len(told_authorized) <= 1, results
    assert consumed <= 1, f"the approval was consumed {consumed} times"
    assert issued == consumed, (issued, consumed)
    assert len(told_authorized) <= issued
    _chain_from_database(database, TENANT)


# ---- Database-authoritative time --------------------------------------------------------------------------------------------------


def _parse_time(text: str):
    from datetime import datetime

    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def test_clock_skew_on_a_host_does_not_change_the_authorization_times(tmp_path, database):
    """Two hosts with opposite clock skews (one day ahead, one day behind) and one accurate host. The issue time of each
    authorization is the database clock, and the validity period is exactly the configured TTL."""
    ahead = Core(tmp_path, "ahead", db_url=database, skew=86400, migrate=True, ttl=60)
    behind = Core(tmp_path, "behind", db_url=database, skew=-86400, ttl=60)
    accurate = Core(tmp_path, "accurate", db_url=database, ttl=60)
    try:
        issued = []
        for host in (ahead, behind, accurate):
            approval = f"human_approved-{uuid.uuid4().hex}"
            call = f"call-{uuid.uuid4().hex[:8]}"
            _inject_approval(database, approval, call)
            before = _db_now(database)
            status, body = host.post(_consequential(f"call-{uuid.uuid4().hex}", call, approval))
            after = _db_now(database)
            assert status == 200 and _authorization(body), (status, body)
            auth = _claims(body)
            issued_at, expires_at = _parse_time(auth["issued_at_utc"]), _parse_time(auth["expires_at_utc"])
            assert (expires_at - issued_at).total_seconds() == 60, (auth["issued_at_utc"], auth["expires_at_utc"])
            # Within the database clock window of the call (a generous bound for the request round trip).
            assert before - _seconds(5) <= issued_at <= after + _seconds(5), (before, issued_at, after)
            issued.append(issued_at)
        # The three hosts issued at database times, not at three clocks a day apart.
        assert max(issued) - min(issued) < _seconds(60), issued
    finally:
        for h in (ahead, behind, accurate):
            h.close()


def _seconds(n: float):
    from datetime import timedelta

    return timedelta(seconds=n)


def test_expiry_is_judged_by_the_database_clock_under_opposite_skews(tmp_path, database):
    """A host a day ahead and a host a day behind both report the authorization expired once the database clock passes its expiry,
    without redisclosing authorization on retry. A skew cannot extend the validity or shorten it."""
    ahead = Core(tmp_path, "ahead", db_url=database, skew=86400, migrate=True, ttl=2)
    behind = Core(tmp_path, "behind", db_url=database, skew=-86400, ttl=2)
    try:
        approval = f"human_approved-{uuid.uuid4().hex}"
        call = f"call-{uuid.uuid4().hex[:8]}"
        _inject_approval(database, approval, call)
        event = _consequential(f"call-exp-{uuid.uuid4().hex}", call, approval)
        status, body = ahead.post(event)
        assert status == 200 and _authorization(body), (status, body)
        auth_id = _claims(body)["authorization_id"]

        record_hash = _committed_record_hash(database, event["event_id"])
        assert body["record_hash"] == record_hash
        # Both hosts acknowledge the existing record without redisclosing the grant.
        for host in (ahead, behind):
            _assert_duplicate_ack(*host.post(event), record_hash)

        time.sleep(3)  # the TTL is 2 seconds, measured on the database clock

        for host in (ahead, behind):
            _assert_duplicate_ack(*host.post(event), record_hash)
        assert _consumption_rows(database, approval) == (1, 1)
        assert _chain_from_database(database, TENANT) == 2
        # The executor status agrees on both hosts.
        for host in (ahead, behind):
            status, body = host.request("GET", f"/execution-authorizations/{RUN}/{auth_id}/status", key=EXECUTOR_KEY)
            assert status == 200 and body.get("state") == "expired", (status, body)
    finally:
        ahead.close()
        behind.close()


# ---- Idempotency -----------------------------------------------------------------------------------------------------------------


def test_a_retry_of_an_authorized_call_returns_only_the_same_record_on_another_host(hosts, database):
    a, b, _ = hosts
    approval = f"human_approved-{uuid.uuid4().hex}"
    call = f"call-{uuid.uuid4().hex[:8]}"
    _inject_approval(database, approval, call)
    event = _consequential(f"call-retry-{uuid.uuid4().hex}", call, approval)

    status, first = a.post(event)
    assert status == 200 and _authorization(first), (status, first)
    # The response to the client was lost: retry on another host with the same request.
    record_hash = _committed_record_hash(database, event["event_id"])
    assert first["record_hash"] == record_hash
    _assert_duplicate_ack(*b.post(event), record_hash)
    assert _consumption_rows(database, approval) == (1, 1)
    assert _chain_from_database(database, TENANT) == 2


def test_a_retry_with_a_different_request_principal_or_tenant_discloses_nothing(hosts, database):
    a, b, _ = hosts
    approval = f"human_approved-{uuid.uuid4().hex}"
    call = f"call-{uuid.uuid4().hex[:8]}"
    _inject_approval(database, approval, call)
    event_id = f"call-diff-{uuid.uuid4().hex}"
    event = _consequential(event_id, call, approval)
    status, first = a.post(event)
    assert status == 200 and _authorization(first), (status, first)
    authorization_id = _claims(first)["authorization_id"]

    changed = _consequential(event_id, call, approval, tool="delete_everything")
    cases = {
        "different payload": (b, changed, AGENT_KEY),
        "different principal": (b, event, AGENT_B_KEY),
        "different tenant": (b, event, OTHER_TENANT_KEY),
    }
    for name, (host, body, key) in cases.items():
        status, reply = host.post(body, key=key)
        # Same tenant: a retry that differs is a refused duplicate (409). Another tenant: its event id is its own namespace
        # (migration 0009), so the request is a new event for that tenant, refused because the approval is not theirs (400).
        expected = (400,) if name == "different tenant" else (409,)
        assert status in expected, (name, status, reply)
        text = json.dumps(reply)
        assert authorization_id not in text, f"{name}: the stored authorization was disclosed"
        assert "execution_authorization" not in reply, name
        assert "record_hash" not in reply, f"{name}: the stored record was disclosed"


def test_a_revoked_approval_stays_revoked_after_duplicate_acknowledgement(hosts, database):
    a, b, _ = hosts
    approval = f"human_approved-{uuid.uuid4().hex}"
    call = f"call-{uuid.uuid4().hex[:8]}"
    _inject_approval(database, approval, call)
    event = _consequential(f"call-rev-{uuid.uuid4().hex}", call, approval)
    status, first = a.post(event)
    assert status == 200 and _authorization(first), (status, first)

    _inject_event(database, _revocation(f"revoke-{uuid.uuid4().hex}", approval))

    record_hash = _committed_record_hash(database, event["event_id"])
    assert first["record_hash"] == record_hash
    _assert_duplicate_ack(*b.post(event), record_hash)
    assert _consumption_rows(database, approval) == (1, 1)
    assert _chain_from_database(database, TENANT) == 3
    auth_id = _claims(first)["authorization_id"]
    for host in (a, b):
        status, reply = host.request("GET", f"/execution-authorizations/{RUN}/{auth_id}/status", key=EXECUTOR_KEY)
        assert status == 200 and reply.get("state") == "revoked", (status, reply)


# ---- Filesystem versus database: the same events give the same answers -----------------------------------------------------------


def test_file_and_database_modes_agree_on_authorization_and_read_endpoints(tmp_path, database):
    approval = f"human_approved-{uuid.uuid4().hex}"
    call = f"call-{uuid.uuid4().hex[:8]}"
    event = _consequential(f"call-compat-{uuid.uuid4().hex}", call, approval)

    # Database mode first: its host runs the migrations, then the approval is a chained record.
    pg_core = Core(tmp_path, "pg-host", db_url=database, migrate=True)
    _inject_approval(database, approval, call)
    # File mode: the same approval is written to the file ledger; the call goes over HTTP.
    file_ledger = tmp_path / "file-host"
    file_ledger.mkdir()
    _append_injected(file_ledger, _approval(approval, call))
    _drop_sidecars(file_ledger)
    file_core = Core(tmp_path, "file-host", anchor_url=database)
    try:
        f_status, f_body = file_core.post(event)
        p_status, p_body = pg_core.post(event)
        assert f_status == p_status == 200, (f_status, p_status, f_body, p_body)
        assert _authorization(f_body) and _authorization(p_body)

        # Both backends acknowledge their own original record without disclosing a second grant.
        _assert_duplicate_ack(*file_core.post(event), f_body["record_hash"])
        _assert_duplicate_ack(*pg_core.post(event), p_body["record_hash"])
        assert p_body["record_hash"] == _committed_record_hash(database, event["event_id"])
        assert _consumption_rows(database, approval) == (1, 1)
        assert _chain_from_database(database, TENANT) == 2

        # The read endpoints give the same evidence answers over the same run.
        for path in (f"/verify/{RUN}", "/verify"):
            fs, fb = file_core.request("GET", path)
            ps, pb = pg_core.request("GET", path)
            assert fs == ps == 200 and fb.get("ok") is True and pb.get("ok") is True, (path, fb, pb)
        f_export_s, f_export = file_core.request("GET", f"/api/export/{RUN}")
        p_export_s, p_export = pg_core.request("GET", f"/api/export/{RUN}")
        assert f_export_s == p_export_s == 200, (f_export, p_export)
        # Two independent runs cannot share hashes: each consequential call carries a random authorization id and an issue time.
        # What must match is the document's shape and its decision: the same fields, the same verdict, the same approval.
        def key_paths(node, prefix=""):
            out = set()
            if isinstance(node, dict):
                for k, v in node.items():
                    out.add(prefix + k)
                    out |= key_paths(v, prefix + k + ".")
            elif isinstance(node, list):
                for item in node:
                    out |= key_paths(item, prefix + "[].")
            return out

        assert key_paths(f_export) == key_paths(p_export), key_paths(f_export) ^ key_paths(p_export)
        assert f_export["decision"] == p_export["decision"], (f_export["decision"], p_export["decision"])
        assert f_export["environment"] == p_export["environment"]

        f_b = file_core.request("GET", f"/bundle-hash/{RUN}")[1]
        p_b = pg_core.request("GET", f"/bundle-hash/{RUN}")[1]
        # Digests of the events cover the random authorization id and issue time of the call, so two runs differ by design. Each
        # mode must still produce a well-formed digest over its own events.
        for doc in (f_b, p_b):
            assert re.fullmatch(r"[0-9a-f]{64}", doc["events_content_sha256"]), doc
        f_c = file_core.request("GET", f"/compliance-summary/{RUN}")
        p_c = pg_core.request("GET", f"/compliance-summary/{RUN}")
        assert f_c[0] == p_c[0] == 200, (f_c, p_c)
    finally:
        file_core.close()
        pg_core.close()


# ---- Startup refusals ------------------------------------------------------------------------------------------------------------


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


def test_formal_shared_scenario_matches_postgres_http_behavior(hosts, database):
    """Exercise the same bounded request/retry/consumption case that TLC checks."""
    scenario = json.loads((REPO / "formal" / "approval-ledger-scenario.json").read_text(encoding="utf-8"))
    assert scenario["schema_version"] == 2
    a, b, _ = hosts
    approval = scenario["approval_event_id"]
    tool_call = scenario["tool_call_id"]
    _inject_approval(database, approval, tool_call)

    first = _consequential(scenario["first_call_event_id"], tool_call, approval)
    status, first_body = a.post(first)
    assert status == 200 and _authorization(first_body), (status, first_body)

    retry = _consequential(scenario["retry_event_id"], tool_call, approval)
    record_hash = _committed_record_hash(database, scenario["first_call_event_id"])
    assert first_body["record_hash"] == record_hash
    _assert_duplicate_ack(*b.post(retry), record_hash)
    assert _consumption_rows(database, approval) == (1, 1)

    # Preserve the approval's tool_call_id binding so policy validation reaches the single-use check.
    second = _consequential(scenario["second_call_event_id"], tool_call, approval)
    status, second_body = b.post(second)
    assert status == 400 and "approval_already_consumed" in json.dumps(second_body), (status, second_body)
    assert not _authorization(second_body)
    assert _chain_from_database(database, TENANT) == scenario["expected"]["committed_events"]
