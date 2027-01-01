"""Multi-container validation: independent Core containers with separate filesystems and network identities, sharing only one
PostgreSQL container. Everything here is created by this test run (a network, volumes, and containers) and removed afterwards.

Requires Docker and a Core image built from the source under test:  AIGOV_TEST_CORE_IMAGE=aigov-core:<tag>
Skipped otherwise. The Core containers run with AIGOV_ENVIRONMENT=dev and the explicit AIGOV_DB_DURABILITY=single_node opt-in,
because this disposable one-node database topology has no synchronous standby. These tests validate shared-ledger HTTP consistency and
process recovery, not zero-loss durability or production failover; the image's default (prod) is not used here.
"""

from __future__ import annotations

import json
import os
import subprocess
import time
import uuid

import pytest

from test_crash_consistency_core import free_port

IMAGE = os.environ.get("AIGOV_TEST_CORE_IMAGE", "")
pytestmark = pytest.mark.skipif(not IMAGE, reason="set AIGOV_TEST_CORE_IMAGE to a Core image built from the source under test")

TENANT = "t1"
AGENT_KEY = "container-agent-key"
RUN = "run-container"
TOOL = "create_file"
AI_SYSTEM = "container-system"
SEED_HEX = "2929292929292929292929292929292929292929292929292929292929292929"
KEY_ID = "exe-container"


def docker(*args: str, check: bool = True) -> str:
    out = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=300)
    if check and out.returncode != 0:
        raise RuntimeError(f"docker {' '.join(args)}: {out.stderr.strip()}")
    return out.stdout.strip()


def _ip(container: str, network: str) -> str:
    return docker("inspect", "-f", "{{(index .NetworkSettings.Networks \"%s\").IPAddress}}" % network, container)


def _wait_http(url: str, timeout: float = 90) -> None:
    import urllib.request

    deadline = time.time() + timeout
    while True:
        try:
            with urllib.request.urlopen(url, timeout=3) as r:
                if r.status == 200:
                    return
        except OSError:
            pass
        if time.time() > deadline:
            raise RuntimeError(f"{url} did not become ready")
        time.sleep(0.5)


@pytest.fixture()
def topology():
    if docker("info", "--format", "{{.ServerVersion}}", check=False) == "":
        pytest.skip("Docker is not available")
    tag = uuid.uuid4().hex[:8]
    net = f"aigov-net-{tag}"
    pg = f"aigov-pg-{tag}"
    cores = [f"aigov-core-{tag}-{n}" for n in range(3)]
    volumes = [f"aigov-ledger-{tag}-{n}" for n in range(3)]
    created_containers: list[str] = []
    created_volumes: list[str] = []
    try:
        docker("network", "create", net)
        pg_port = free_port()
        docker("run", "-d", "--name", pg, "--network", net, "-e", "POSTGRES_PASSWORD=postgres", "-p", f"127.0.0.1:{pg_port}:5432", "postgres:16-alpine")
        created_containers.append(pg)
        import psycopg

        db = f"aigov_container_test_{tag}"
        deadline = time.time() + 90
        while True:
            try:
                with psycopg.connect(f"postgresql://postgres:postgres@127.0.0.1:{pg_port}/postgres", autocommit=True, connect_timeout=3) as c:
                    c.execute(f'create database "{db}"')
                break
            except Exception:
                if time.time() > deadline:
                    raise
                time.sleep(0.5)
        db_url_host = f"postgresql://postgres:postgres@127.0.0.1:{pg_port}/{db}"
        db_url_net = f"postgresql://postgres:postgres@{pg}:5432/{db}"

        keys = {AGENT_KEY: TENANT}
        principals = {AGENT_KEY: {"principal": "agent:container", "identity": "agent:container", "role": "agent", "tenant": TENANT}}
        ports = []
        for n, name in enumerate(cores):
            docker("volume", "create", volumes[n])
            created_volumes.append(volumes[n])
            port = free_port()
            ports.append(port)
            env = [
                "-e", "AIGOV_ENVIRONMENT=dev",
                "-e", "AIGOV_LEDGER_BACKEND=postgres",
                "-e", "AIGOV_DB_DURABILITY=single_node",  # Disposable one-node test DB; not a production durability claim.
                "-e", f"AIGOV_DATABASE_URL={db_url_net}",
                "-e", f"AIGOV_API_KEYS={AGENT_KEY}",
                "-e", f"AIGOV_API_KEYS_JSON={json.dumps(keys)}",
                "-e", f"AIGOV_PRINCIPALS_JSON={json.dumps(principals)}",
                "-e", f"AIGOV_EXECUTION_AUTH_SIGNING_SEED_HEX={SEED_HEX}",
                "-e", f"AIGOV_EXECUTION_AUTH_KEY_ID={KEY_ID}",
                "-e", "AIGOV_BIND=0.0.0.0:8088",
            ]
            if n == 0:
                env += ["-e", "AIGOV_AUTO_MIGRATE=1"]
            docker("run", "-d", "--name", name, "--network", net, "-v", f"{volumes[n]}:/var/lib/aigov/ledger",
                   "-p", f"127.0.0.1:{port}:8088", *env, IMAGE)
            created_containers.append(name)
            if n == 0:
                # Migrations run once, before the others start.
                _wait_http(f"http://127.0.0.1:{port}/health")
        for port in ports:
            _wait_http(f"http://127.0.0.1:{port}/health")
        yield {"net": net, "pg": pg, "cores": cores, "ports": ports, "volumes": volumes, "db_host": db_url_host, "db_net": db_url_net}
    finally:
        for c in created_containers:
            docker("rm", "-f", c, check=False)
        for v in created_volumes:
            docker("volume", "rm", "-f", v, check=False)
        docker("network", "rm", net, check=False)


def _http(port: int, method: str, path: str, body: dict | None = None, key: str = AGENT_KEY) -> tuple[int, dict]:
    import urllib.error
    import urllib.request

    data = json.dumps(body).encode() if body is not None else None
    headers = {"Authorization": f"Bearer {key}"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, {"raw": raw.decode(errors="replace")}


def _approval_row(db_host: str, approval: str, call: str) -> None:
    import hashlib

    import psycopg

    event = {
        "event_id": approval, "event_type": "human_approved", "ts_utc": "2026-11-26T10:00:00Z", "actor": "human",
        "system": "containers", "run_id": RUN,
        "payload": {"ai_system_id": AI_SYSTEM, "decision": "approve", "scope": "tool_execution", "tool_call_id": call},
    }
    event_json = json.dumps(event)
    with psycopg.connect(db_host) as conn, conn.transaction():
        conn.execute("insert into ledger_heads (tenant_id, seq, head_hash) values (%s, 0, 'GENESIS') on conflict do nothing", (TENANT,))
        seq, head = conn.execute("select seq, head_hash from ledger_heads where tenant_id = %s for update", (TENANT,)).fetchone()
        rh = hashlib.sha256(f"{head}\n{event_json}".encode()).hexdigest()
        conn.execute(
            "insert into ledger_events (tenant_id, seq, event_id, prev_hash, record_hash, event_json, event_type, run_id) values (%s,%s,%s,%s,%s,%s,%s,%s)",
            (TENANT, seq + 1, approval, head, rh, event_json, "human_approved", RUN),
        )
        conn.execute("update ledger_heads set seq = %s, head_hash = %s where tenant_id = %s", (seq + 1, rh, TENANT))


def _consequential(event_id: str, call: str, approval: str) -> dict:
    return {
        "event_id": event_id, "event_type": "consequential_tool_call", "ts_utc": "2026-11-26T10:00:00Z", "actor": "agent",
        "system": "containers", "run_id": RUN,
        "payload": {"ai_system_id": AI_SYSTEM, "tool_name": TOOL, "tool_call_id": call, "approval_event_id": approval,
                    "args_binding_hash": "a" * 64},
    }


@pytest.mark.skip(reason="RETIRED: asserts the legacy execution-authorization issuance (execution_authorization in the evidence response), which Core refuses with LEGACY_AUTHORIZATION_RETIRED. Exactly-once consumption under the hybrid contract is covered by the Core PostgreSQL suite (authorization_pg) and the Compliance Engine concurrency tests.")
def test_independent_containers_share_only_the_database_and_agree(topology):
    cores, ports = topology["cores"], topology["ports"]

    # Separate network identities and separate filesystems.
    ips = {_ip(c, topology["net"]) for c in cores}
    assert len(ips) == len(cores), ips
    for c in cores:
        listing = docker("exec", c, "sh", "-c", "ls -A /var/lib/aigov/ledger")
        assert listing == "", f"{c} wrote a file ledger in database mode: {listing}"

    approval = f"human_approved-{uuid.uuid4().hex}"
    call = f"call-{uuid.uuid4().hex[:8]}"
    _approval_row(topology["db_host"], approval, call)

    # Authorization is issued once, across all containers.
    results = [_http(p, "POST", "/evidence", _consequential(f"call-{i}-{uuid.uuid4().hex}", call, approval)) for i, p in enumerate(ports)]
    authorized = [r for r in results if r[0] == 200 and r[1].get("execution_authorization")]
    assert len(authorized) == 1, results
    assert all(r[0] == 400 for r in results if r not in authorized), results

    # Read endpoints agree across containers: same decision and same shape.
    documents = [_http(p, "GET", f"/api/export/{RUN}") for p in ports]
    assert all(s == 200 for s, _ in documents), documents
    assert len({json.dumps(d["decision"], sort_keys=True) for _, d in documents}) == 1
    for p in ports:
        status, verify = _http(p, "GET", "/verify")
        assert status == 200 and verify.get("ok") is True, verify
        status, _ = _http(p, "GET", f"/compliance-summary/{RUN}")
        assert status == 200

    # Security: a wrong key is refused by every container.
    for p in ports:
        assert _http(p, "POST", "/evidence", _consequential("x", call, approval), key="wrong")[0] == 401


@pytest.mark.skip(reason="RETIRED: asserts the legacy execution-authorization issuance (execution_authorization in the evidence response), which Core refuses with LEGACY_AUTHORIZATION_RETIRED. Exactly-once consumption under the hybrid contract is covered by the Core PostgreSQL suite (authorization_pg) and the Compliance Engine concurrency tests.")
def test_a_killed_container_is_survived_by_the_others_and_rejoins_with_the_same_state(topology):
    cores, ports = topology["cores"], topology["ports"]
    approval = f"human_approved-{uuid.uuid4().hex}"
    call = f"call-{uuid.uuid4().hex[:8]}"
    _approval_row(topology["db_host"], approval, call)

    docker("kill", cores[0])
    killed_at = time.time()
    status, body = _http(ports[1], "POST", "/evidence", _consequential(f"call-survivor-{uuid.uuid4().hex}", call, approval))
    recovered_in = time.time() - killed_at
    assert status == 200 and body.get("execution_authorization"), (status, body)
    assert recovered_in < 30, recovered_in

    docker("start", cores[0])
    _wait_http(f"http://127.0.0.1:{ports[0]}/health")
    status, body = _http(ports[0], "POST", "/evidence", _consequential(f"call-rejoin-{uuid.uuid4().hex}", call, approval))
    assert status == 400 and "approval_already_consumed" in json.dumps(body), (status, body)
    status, verify = _http(ports[0], "GET", "/verify")
    assert status == 200 and verify.get("ok") is True
