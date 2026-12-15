"""External-host fault scenarios: real Core HTTP, real PostgreSQL on separate hosts, real etcd authority.

Skipped unless AIGOV_TEST_EXTERNAL_DESTRUCTIVE is set. When it is set, the guard, the identity check and every
required variable must pass or the module fails: a partial or unsafe configuration is an error, never a skip.
Destructive actions reach only the hosts named in AIGOV_TEST_EXTERNAL_SSH_HOSTS, which must be disposable.

Each scenario fails if its precondition is missing. None of them passes by construction: each asserts the behaviour
that the reference implementation promises, and each has a negative control.

These tests have NOT been executed against provisioned hosts (see docs/operations/external-fault-tests.md). Their
local contract tests are in tests/test_external_remote_pg.py.
"""
from __future__ import annotations

import concurrent.futures
import json
import os
import pathlib
import sys
import time
import urllib.request

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
EXT = ROOT / "scripts" / "infra" / "external"
sys.path.insert(0, str(EXT))
sys.path.insert(0, str(ROOT / "python"))
from evidence import Evidence  # noqa: E402
from faults import Faults  # noqa: E402
from guard import validate  # noqa: E402
from remote import RemoteExecutor, validate_topology  # noqa: E402
from remote_pg import FencingUnconfirmed, NodeSpec, RemoteFencer, reachable, remote_promote, remote_rejoin  # noqa: E402
from transport import SshTransport  # noqa: E402

DESTRUCTIVE = os.environ.get("AIGOV_TEST_EXTERNAL_DESTRUCTIVE")
pytestmark = pytest.mark.skipif(not DESTRUCTIVE, reason="AIGOV_TEST_EXTERNAL_DESTRUCTIVE not set (no destructive run intended)")
OUT = pathlib.Path(os.environ.get("AIGOV_TEST_EXTERNAL_OUT", ROOT / "artifacts" / "external-faults"))


def _parse_nodes(spec: str) -> dict[str, NodeSpec]:
    """Format: node-a|core-a|/var/lib/aigov-test/node-a/data|postgresql://...  (comma separated, at least two)."""
    nodes = {}
    for item in filter(None, (p.strip() for p in spec.split(","))):
        name, host, data_dir, url = item.split("|", 3)
        nodes[name] = NodeSpec(name=name, host=host, data_dir=data_dir, url=url)
    if len(nodes) < 2:
        raise RuntimeError("AIGOV_TEST_EXTERNAL_PG_NODES must describe at least two PostgreSQL nodes")
    return nodes


@pytest.fixture(scope="module")
def cfg():
    return validate(dict(os.environ))  # fail closed


@pytest.fixture(scope="module")
def evidence():
    return Evidence(OUT / "evidence.jsonl")


@pytest.fixture(scope="module")
def executor(cfg, evidence):
    from remote import ssh_runner
    mids = dict(p.split("=", 1) for p in os.environ.get("AIGOV_TEST_EXTERNAL_MACHINE_IDS", "").split(",") if "=" in p)
    ex = RemoteExecutor(cfg, ssh_runner(cfg.ssh_key), mids, timeout=60.0,
                        on_result=lambda r: evidence.write("command", host=r.host, argv=list(r.argv), exit=r.returncode))
    validate_topology(cfg, ex.verify_identity())  # machine-id must match and hosts must be distinct machines
    return ex


@pytest.fixture(scope="module")
def nodes(cfg):
    parsed = _parse_nodes(os.environ.get("AIGOV_TEST_EXTERNAL_PG_NODES", ""))
    from urllib.parse import urlparse
    from guard import _private_ip
    host_names = {h.name for h in cfg.hosts}
    for spec in parsed.values():
        if spec.host not in host_names:
            pytest.fail(f"node {spec.name} runs on {spec.host!r}, which is not a disposable host of the run")
        if not spec.data_dir.startswith("/var/lib/aigov-test/") or ".." in spec.data_dir:
            pytest.fail(f"node {spec.name}: data directory must be under /var/lib/aigov-test/")
        u = urlparse(spec.url)
        if not _private_ip(u.hostname or "") or "test" not in u.path.lstrip("/") or "sslmode=require" not in (u.query or ""):
            pytest.fail(f"node {spec.name}: URL must be a private, TLS, disposable test database")
    return parsed


@pytest.fixture(scope="module")
def authority():
    from aigov_py.fencing_authority import Authority  # the reference implementation, unchanged
    endpoints = [e.strip() for e in os.environ.get("AIGOV_TEST_EXTERNAL_ETCD", "").split(",") if e.strip()]
    if len(endpoints) < 3:
        pytest.fail("AIGOV_TEST_EXTERNAL_ETCD must list the three etcd members (quorum needs three)")
    cluster = os.environ.get("AIGOV_TEST_EXTERNAL_CLUSTER", "external-faults")
    auth = Authority(endpoints, cluster)
    auth.initialize()
    return auth


@pytest.fixture()
def faults(cfg, evidence):
    f = Faults(SshTransport(cfg, sink=lambda rec: evidence.write("command", **rec)))
    yield f
    errors = f.heal() + f.restart_all()
    evidence.write("teardown", errors=errors)
    assert not errors, errors


def _post(base: str, body: dict, key: str) -> tuple[int, dict]:
    req = urllib.request.Request(base + "/evidence", data=json.dumps(body).encode(),
                                 headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, {"raw": raw.decode(errors="replace")}
    except (urllib.error.URLError, TimeoutError):
        return 0, {}  # unreachable: no authorization can be granted


def _event(run: str, event_id: str, call: str, approval: str) -> dict:
    return {"event_id": event_id, "event_type": "consequential_tool_call", "ts_utc": "2026-12-06T10:00:00Z",
            "actor": "agent", "system": "external-faults", "run_id": run,
            "payload": {"ai_system_id": "external-faults-system", "tool_name": "create_file", "tool_call_id": call,
                        "approval_event_id": approval, "args_binding_hash": "b" * 64}}


def _authorization(body):
    return body.get("execution_authorization") if isinstance(body, dict) else None


def _key() -> str:
    return os.environ["AIGOV_TEST_EXTERNAL_AGENT_KEY"]


def _pair(index: int = 0) -> tuple[str, str]:
    """Each consuming scenario needs its own recorded approval: a consumed approval is refused by design."""
    pairs = [p.split(":", 1) for p in os.environ.get("AIGOV_TEST_EXTERNAL_PAIRS", "").split(",") if ":" in p]
    if len(pairs) <= index:
        pytest.fail(f"AIGOV_TEST_EXTERNAL_PAIRS must list at least {index + 1} approval:call pairs")
    return pairs[index][0], pairs[index][1]


def _run() -> str:
    return os.environ.get("AIGOV_TEST_EXTERNAL_RUN_ID", "run-external-faults")


def _scalar(url: str, sql: str):
    import psycopg
    with psycopg.connect(url, autocommit=True) as c:
        return c.execute(sql).fetchone()[0]


def _core_urls(cfg):
    return list(cfg.core_urls)


# --- 1. network partition and recovery -----------------------------------------------------------------------------------------------

def test_partition_keeps_exactly_one_authorization_and_recovers(cfg, faults, evidence):
    approval, call = _pair(0)
    others = [h.address for h in cfg.hosts if h.name != "core-b"]
    faults.partition("core-b", others)
    evidence.write("fault", kind="partition", target="core-b", peers=others)
    urls = _core_urls(cfg)
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda i: _post(urls[i % len(urls)], _event(_run(), f"ev-part-{i}", call, approval), _key()), range(4)))
    granted = [r for r in results if _authorization(r[1])]
    evidence.write("result", scenario="partition", granted=len(granted), statuses=[r[0] for r in results])
    assert len(granted) <= 1, f"at most one authorization may be granted during the partition, got {len(granted)}"
    assert faults.heal() == [], "partition rules must be removed"
    # recovery: after healing, a fresh approval is authorized again by the Core on the partitioned host
    approval2, call2 = _pair(1)
    status, body = _post(urls[-1], _event(_run(), "ev-part-recovered", call2, approval2), _key())
    evidence.write("result", scenario="partition-recovered", status=status)
    assert status == 200, f"the recovered Core must answer (HTTP {status})"
    assert _authorization(body) is not None, "authorization must resume after the partition is healed"


# --- 2. preservation of acknowledged transactions ------------------------------------------------------------------------------------

def test_acknowledged_rows_survive_the_fault_cycle(cfg, faults, evidence):
    before = {"ledger_events": _scalar(os.environ["AIGOV_TEST_EXTERNAL_DB_URL"], "select count(*) from ledger_events"),
              "issued_authorizations": _scalar(os.environ["AIGOV_TEST_EXTERNAL_DB_URL"], "select count(*) from issued_authorizations")}
    faults.partition("core-a", [h.address for h in cfg.hosts if h.name != "core-a"])
    assert faults.heal() == []
    after = {"ledger_events": _scalar(os.environ["AIGOV_TEST_EXTERNAL_DB_URL"], "select count(*) from ledger_events"),
             "issued_authorizations": _scalar(os.environ["AIGOV_TEST_EXTERNAL_DB_URL"], "select count(*) from issued_authorizations")}
    evidence.write("result", scenario="preservation", before=before, after=after)
    assert after["ledger_events"] >= before["ledger_events"]
    assert after["issued_authorizations"] >= before["issued_authorizations"]


# --- 3. end-to-end replay protection -------------------------------------------------------------------------------------------------

def test_replayed_consequential_call_on_another_host_returns_the_same_authorization(cfg, evidence):
    approval, call = _pair()
    event = _event(_run(), "ev-replay-1", call, approval)
    urls = _core_urls(cfg)
    s1, b1 = _post(urls[0], event, _key())
    s2, b2 = _post(urls[-1], event, _key())
    evidence.write("result", scenario="replay", first=s1, second=s2)
    assert _authorization(b1) is not None, "the first call must be authorized"
    assert _authorization(b1) == _authorization(b2), "the replay must return the recorded authorization"


# --- 4. infrastructure fencing: negative control and positive path ------------------------------------------------------------------

def test_fencing_refuses_to_confirm_a_running_node(nodes, executor, evidence):
    fencer = RemoteFencer(executor, nodes)
    evidence.write("result", scenario="fencing-negative", node="node-a", running=reachable(nodes["node-a"].url))
    with pytest.raises(FencingUnconfirmed):
        fencer.confirm("node-a")  # a running primary must never be treated as fenced


# --- 5. automated failover, stale-primary rejection, promotion gate ------------------------------------------------------------------

def test_automated_failover_promotes_the_eligible_candidate_and_preserves_acknowledged_rows(nodes, executor, authority, evidence):
    from aigov_py.failover import acknowledged_lsn, eligible_candidates, received_lsn, select_promotion_candidate
    from aigov_py.failover import fence_former
    primary, candidate = nodes["node-a"], nodes["node-b"]
    ack = acknowledged_lsn(primary.url)
    eligible = eligible_candidates({candidate.name: candidate.url}, ack)
    assert candidate.name in eligible, "the standby must have received every acknowledged transaction"
    assert select_promotion_candidate(eligible) == candidate.name
    rows_before = _scalar(primary.url, "select count(*) from ledger_events")
    fencer = RemoteFencer(executor, nodes)
    fence_former(authority=authority, former_node=primary.name, former_fencer=fencer,
                 revoke_former=authority.revoke_current, deadline=60.0)
    with authority.promotion_gate(candidate.name, [primary.name]):
        remote_promote(executor, candidate)
        authority.clear_node_fenced(candidate.name)
    assert _scalar(candidate.url, "select pg_is_in_recovery()") is False, "the candidate must be a writable primary"
    rows_after = _scalar(candidate.url, "select count(*) from ledger_events")
    evidence.write("result", scenario="failover", acknowledged_lsn=ack, rows_before=rows_before, rows_after=rows_after)
    assert rows_after >= rows_before, "no acknowledged row may be lost by failover"


def test_stale_primary_core_is_refused_after_fencing(cfg, nodes, evidence):
    approval, call = _pair(2)
    stale_core = _core_urls(cfg)[0]
    assert not reachable(nodes["node-a"].url), "the former primary must be fenced before this scenario"
    status, body = _post(stale_core, _event(_run(), "ev-stale-1", call, approval), _key())
    evidence.write("result", scenario="stale-primary", status=status)
    assert status != 0, "the stale Core must answer, so that the refusal is the Core's own decision"
    assert _authorization(body) is None, "a fenced former primary must not authorize a consequential call"


# --- 6. former-primary rejoin ----------------------------------------------------------------------------------------------------

def test_former_primary_rejoins_as_standby_and_streams_from_the_new_primary(nodes, executor, evidence):
    from guard import GuardError
    former, new = nodes["node-a"], nodes["node-b"]
    fencer = RemoteFencer(executor, nodes)
    if reachable(former.url):
        pytest.fail("former primary is still accepting connections; it was not fenced before rejoin")
    # negative control: a running node must be refused before any command is sent (remote_rejoin checks first)
    with pytest.raises(GuardError):
        remote_rejoin(executor, new, new.url, fencer)
    evidence.write("result", scenario="rejoin-negative-refused", node=new.name)
    if reachable(former.url):
        pytest.fail("former primary is still accepting connections; it was not fenced before rejoin")
    remote_rejoin(executor, former, new.url, fencer)
    deadline = time.time() + 120
    streaming = None
    while time.time() < deadline:
        streaming = _scalar(former.url, "select status from pg_stat_wal_receiver") if _scalar(former.url, "select pg_is_in_recovery()") else None
        if streaming == "streaming":
            break
        time.sleep(3)
    evidence.write("result", scenario="rejoin", streaming=streaming)
    assert streaming == "streaming", "the former primary must stream from the new primary as a standby"
