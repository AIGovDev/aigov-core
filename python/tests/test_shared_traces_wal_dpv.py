"""Shared executable traces for formal/WalAck.tla, replayed on a real synchronous PostgreSQL pair and a real Core (R06, R10, H01-H03).

The real system: a primary and a synchronous standby (Cluster), and a Core in Sync mode that writes a consequential authorization and
answers only after the standby flushed the commit's WAL position (the acknowledgement barrier, with its timeout).

Mapping: Commit is a consequential request started in the background (the commit is written on the primary); Freeze and Resume stop and
continue the standby's processes; StandbyFlush is the standby's flush of the commit position; Release is the Core's 200 response (the client
is told "acknowledged"); Timeout is the Core's 503 DURABILITY_NOT_CONFIRMED response.

Boundary of the observation: the model's Commit, StandbyFlush, Resume, and Release are separate states, but with a running standby the flush
and the answer follow within milliseconds, inside one request. At a running Commit or Resume the replay does not compare standbyFlush, released
or refused; at a StandbyFlush it does not compare released or refused. Every other step is compared in full, and every frozen step is compared
in full, because the flush and the answer are then held and the state is stable.
"""

from __future__ import annotations

import json
import os
import signal
import threading
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

import psycopg
import pytest

from test_pg_failover_dpv import Cluster, _process_tree
from test_pg_multihost_http import Core, _consequential, _inject_approval

TRACES = Path(__file__).resolve().parents[2] / "formal" / "traces"
BARRIER_MS = "4000"


def _traces(name: str) -> dict:
    return {t["name"]: t for t in json.loads((TRACES / f"{name}.json").read_text())["traces"]}


class Wal:
    def __init__(self, tmp: Path, cluster: Cluster, core: Core, db_url: str, tool: str, approval: str) -> None:
        self.tmp = tmp
        self.cluster = cluster
        self.core = core
        self.db_url = db_url
        self.tool = tool
        self.approval = approval
        self.event = f"wal-{uuid.uuid4().hex[:8]}"
        self.pending = None  # the background request
        self.result: dict = {}
        self.commit_lsn: str | None = None
        self.commit_done = False
        self.standby_up = True
        self.stopped_pids: list[int] = []

    # --- observation -------------------------------------------------------------------------------------------------

    def _flush_lsn(self):
        with psycopg.connect(self.db_url, autocommit=True) as c:
            row = c.execute("select flush_lsn::text from pg_stat_replication where sync_state in ('sync','quorum')").fetchone()
        return row[0] if row else None

    def _flushed(self) -> bool:
        if self.commit_lsn is None:
            return False
        with psycopg.connect(self.db_url, autocommit=True) as c:
            return bool(c.execute("select count(*) from pg_stat_replication where sync_state in ('sync','quorum') "
                                  "and flush_lsn >= %s::pg_lsn", (self.commit_lsn,)).fetchone()[0])

    def observe(self) -> dict:
        flushed = 1 if (self.commit_done and self._flushed()) else 0
        return {
            "primaryLsn": 1 if self.commit_done else 0,
            "standbyFlush": flushed,
            "standbyUp": self.standby_up,
            "commitLsn": 1 if self.commit_done else 0,
            "released": self.result.get("status") == 200,
            "refused": self.result.get("status") == 503,
        }

    # --- actions -------------------------------------------------------------------------------------------------------

    def _post(self):
        body = json.dumps(_consequential(self.event, self.tool, self.approval)).encode()
        req = urllib.request.Request(self.core.url + "/evidence", data=body, method="POST",
                                     headers={"Authorization": "Bearer pg-agent-key", "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=90) as r:
                self.result = {"status": r.status, "body": r.read()}
        except urllib.error.HTTPError as e:
            self.result = {"status": e.code, "body": e.read()}
        except Exception as exc:  # noqa: BLE001
            self.result = {"status": None, "error": repr(exc)}

    def do_commit(self):
        if self.commit_done:
            return "refused", "already committed"
        with psycopg.connect(self.db_url, autocommit=True) as c:
            before = c.execute("select pg_current_wal_lsn()::text").fetchone()[0]
        self.pending = threading.Thread(target=self._post, daemon=True)
        self.pending.start()
        deadline = time.time() + 20
        while time.time() < deadline:
            with psycopg.connect(self.db_url, autocommit=True) as c:
                now = c.execute("select pg_current_wal_lsn()::text").fetchone()[0]
            if now != before:
                with psycopg.connect(self.db_url, autocommit=True) as c:
                    self.commit_lsn = c.execute("select pg_current_wal_lsn()::text").fetchone()[0]
                self.commit_done = True
                return "accepted", None
            time.sleep(0.05)
        return "refused", "the commit did not reach the write-ahead log"

    def do_freeze(self):
        if not self.standby_up:
            return "refused", "already frozen"
        self.stopped_pids = _process_tree(self.cluster.standby_pid())
        for p in self.stopped_pids:
            os.kill(p, signal.SIGSTOP)
        self.standby_up = False
        return "accepted", None

    def do_resume(self):
        if self.standby_up:
            return "refused", "not frozen"
        for p in self.stopped_pids:
            try:
                os.kill(p, signal.SIGCONT)
            except ProcessLookupError:
                pass
        self.standby_up = True
        return "accepted", None

    def _wait_response(self, seconds: float):
        end = time.time() + seconds
        while time.time() < end and self.result == {}:
            time.sleep(0.1)

    def do_standby_flush(self):
        if self.commit_lsn is None:
            return "refused", "no commit"
        end = time.time() + 15
        while time.time() < end:
            if self._flushed():
                return "accepted", None
            time.sleep(0.1)
        return "refused", "the standby did not flush the commit position"

    def do_release(self):
        self._wait_response(30)
        if self.result.get("status") == 200:
            return "accepted", None
        return "refused", f"no acknowledgement: {self.result.get('status')}"

    def do_timeout(self):
        self._wait_response(30)
        body = self.result.get("body", b"")
        if self.result.get("status") == 503 and b"DURABILITY_NOT_CONFIRMED" in body:
            return "accepted", None
        return "refused", f"expected DURABILITY_NOT_CONFIRMED, got {self.result.get('status')}"

    def probe_release_is_held(self):
        """A frozen standby holds the answer: no acknowledgement may be released within the observation window."""
        time.sleep(1.5)
        return ("accepted", None) if self.result.get("status") == 200 else ("refused", "no acknowledgement while the standby is frozen")

    def probe_flush_is_held(self):
        time.sleep(1.5)
        return ("accepted", None) if self._flushed() else ("refused", "the frozen standby did not flush")


def _run(w: Wal, trace: dict) -> list[tuple]:
    problems = []
    for k, step in enumerate(trace["steps"]):
        action, kind, expect, post = step["action"], step["kind"], step["expect"], step["post"]
        if kind == "do":
            outcome, detail = {"Commit": w.do_commit, "Freeze": w.do_freeze, "Resume": w.do_resume, "StandbyFlush": w.do_standby_flush,
                               "Release": w.do_release, "Timeout": w.do_timeout}[action]()
        elif action == "Release":
            outcome, detail = w.probe_release_is_held()
        elif action == "StandbyFlush":
            outcome, detail = w.probe_flush_is_held()
        else:
            raise ValueError(action)
        if outcome != expect:
            problems.append((k, "outcome", f"{action}: model expects {expect}, implementation {outcome}: {detail}"))
            break
        observed = w.observe()
        compare = {key: post[key] for key in post}
        # A running standby flushes and answers within the same request, so the flush and the answer are not separable from outside at
        # these steps: Commit and Resume (the flush follows at once), and StandbyFlush (the answer follows the flush). See the docstring.
        unstable: set[str] = set()
        if kind == "do" and action in ("Commit", "Resume") and w.standby_up:
            unstable |= {"standbyFlush", "released", "refused"}
        if kind == "do" and action == "StandbyFlush":
            unstable |= {"released", "refused"}
        for key in unstable:
            compare.pop(key, None)
            observed.pop(key, None)
        diffs = {key: (compare[key], observed.get(key)) for key in compare if compare[key] != observed.get(key)}
        if diffs:
            problems.append((k, "state", f"after {action}: {diffs}"))
            break
    return problems


def _setup(tmp_path: Path, tag: str):
    cluster = Cluster(tmp_path / f"pg-{tag}", sync=True)
    db = cluster.create_db(f"wal{uuid.uuid4().hex[:6]}")
    url = cluster.url(cluster.p_port, db)
    cluster.wait_caught_up()
    core = Core(tmp_path, f"wal-core-{tag}", db_url=url, migrate=True,
                extra_env={"AIGOV_DB_DURABILITY": "sync", "AIGOV_DB_CONFIRM_TIMEOUT_MS": BARRIER_MS})
    tool = f"tool-{uuid.uuid4().hex[:6]}"
    approval = f"appr-{uuid.uuid4().hex[:6]}"
    _inject_approval(url, approval, tool)
    cluster.wait_caught_up()
    return cluster, core, url, tool, approval


@pytest.fixture()
def wal_env(tmp_path):
    pg_bin = Path(os.environ.get("DPV_PG_BIN", "/opt/homebrew/opt/postgresql@16/bin"))
    if not all((pg_bin / name).is_file() for name in ("initdb", "pg_ctl", "pg_basebackup")):
        pytest.skip("set DPV_PG_BIN to a PostgreSQL bin directory")
    made = []

    def make(tag: str):
        env = _setup(tmp_path, tag)
        made.append(env)
        return env

    yield make
    for cluster, core, *_ in made:
        # A frozen process cannot act on a shutdown signal, so resume the standby tree before stopping the cluster.
        for pid in _process_tree(cluster.standby_pid()) if (cluster.s_dir / "postmaster.pid").exists() else []:
            try:
                os.kill(pid, signal.SIGCONT)
            except ProcessLookupError:
                pass
        core.close()
        cluster.stop()


@pytest.mark.skipif(not Path("/opt/homebrew/opt/postgresql@16/bin/pg_ctl").exists() and not os.environ.get("DPV_PG_BIN"),
                    reason="set DPV_PG_BIN to a PostgreSQL 16 bin directory")
@pytest.mark.parametrize("scenario", ["acknowledged_after_standby_flush", "refused_while_the_standby_is_frozen",
                                      "held_until_the_standby_resumes"])
def test_faithful_wal_trace_is_reproduced_step_by_step(wal_env, scenario):
    trace = _traces("wal-faithful")[scenario]
    cluster, core, url, tool, approval = wal_env(scenario[:6])
    problems = _run(Wal(core.ledger.parent, cluster, core, url, tool, approval), trace)
    assert problems == [], problems


@pytest.mark.parametrize("scenario", ["refused_while_the_standby_is_frozen"])
def test_a_release_without_flush_mutant_is_detected_where_the_faithful_model_holds_the_answer(wal_env, scenario):
    """Negative control: the mutant releases the acknowledgement while the standby is frozen. The Core holds the answer, so the replay
    must report the mismatch at the probe where the mutant predicted an acknowledgement."""
    trace = _traces("wal-mut")[scenario]
    probe = [s["index"] for s in trace["steps"] if s["expect"] == "accepted" and s["kind"] == "probe"]
    assert len(probe) == 1, probe
    cluster, core, url, tool, approval = wal_env("mutant")
    problems = _run(Wal(core.ledger.parent, cluster, core, url, tool, approval), trace)
    assert problems, "the replay did not detect the mutant"
    step, kind, detail = problems[0]
    assert kind == "outcome" and step == probe[0] and "model expects accepted, implementation refused" in detail, problems[0]
