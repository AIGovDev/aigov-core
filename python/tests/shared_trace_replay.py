"""Replays a shared trace (generated from TLC's graph of formal/FencedAuthority.tla) against the real implementation (R06, R10).

The real system for one trace: a three-member etcd quorum (the authority), a PostgreSQL primary and a synchronous standby (node n1 and node
n2), a real Core process per node that holds the authority while it runs, and the fenced target in the database. Each model step is
executed through the implementation's own entry point. After each step the observable state is read back from the real system, and it is
compared with the model's post-state for that step, field by field. A step whose outcome differs from the model's expectation, or a state
that differs from the model's, is a divergence.

Mapping (model action -> implementation entry point):
  Acquire(n)    start the Core for node n; it acquires the authority at startup (refused if the authority is held or the node cannot write)
  Revoke        revoke the authority's lease only (the record is not changed)
  Fence(n)      stop the Core of n and the postmaster of n, and confirm both stopped (LocalProcessFencer)
  FenceBegin    Authority.begin_fence: the holder's fence record leaves held (R-10)
  FenceEnd      Authority.end_fence: the record becomes fenced only when the holder's lease is gone and its node is recorded
  RecordFence(n) Authority.record_node_fenced(n): the node is recorded as fenced, after its physical stop (refused when not stopped)
  Promote(n)    failover.promote_candidate: the promotion gate checks that every other current primary is recorded; then promote
  Rejoin(n)     failover.rejoin_as_standby: return the fenced former primary as a standby; its record is cleared
  Issue(n,id)   POST /evidence to the Core of n (refused when the Core is not running or does not hold the authority)
  Apply(id,e)   fenced_target.execute with the signed authorization (refused when the target refuses it)
  Advance(e)    fenced_target.advance_epoch for the epoch of the model's current authority
  crash         interrupt the real fence_former procedure: after the physical fence (before its record), or after the record (before
                the lease fence completes). Nothing else may change, which is what makes the procedure safe to resume.

Model epochs are the numbers 1, 2, ... in acquisition order. The authority's epochs are etcd revisions, so each real epoch is mapped to the
model epoch of the acquisition that produced it.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import uuid
from dataclasses import dataclass, field
from pathlib import Path

import psycopg

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[0] / "aigov_py"))
sys.path.insert(0, str(HERE))
import failover as fo  # noqa: E402
import fenced_target as ft  # noqa: E402
import fencing_authority as fa  # noqa: E402

from infra_fencing import FencingUnconfirmed, LocalProcessFencer  # noqa: E402

SCHEMA_SQL = (HERE / "fixtures" / "fenced_target_schema.sql").read_text()
NODES = ("n1", "n2")
RESOURCE = "trace-resource"


class CrashAfterRecord:
    """Stands in for the authority in fence_former: the record is written, then the procedure is interrupted before it completes."""

    def __init__(self, real) -> None:
        self.real = real

    def record_node_fenced(self, node):
        self.real.record_node_fenced(node)
        raise RuntimeError("interrupted after the node's fence was recorded (crash step)")

    def __getattr__(self, name):
        return getattr(self.real, name)


class CrashAfterFence:
    """Confirms the fence, then interrupts the procedure before promotion (the crash step)."""

    def __init__(self, real) -> None:
        self.real = real

    def fence(self, node, deadline=30.0):
        self.real.fence(node, deadline=deadline)
        raise RuntimeError("interrupted after the former primary was fenced (crash step)")


@dataclass
class Observed:
    authEpoch: int
    holder: str
    accepted: int
    applied: list
    log: list
    issued: list
    nodeEpoch: dict
    isPrimary: dict
    fenced: dict
    gen: str
    recorded: dict


@dataclass
class Divergence:
    step: int
    kind: str
    detail: str


@dataclass
class Result:
    trace: str
    steps: int
    divergences: list = field(default_factory=list)


def _projection_of(obs: Observed) -> dict:
    return {
        "authEpoch": obs.authEpoch, "holder": obs.holder, "accepted": obs.accepted, "applied": sorted(obs.applied),
        "log": list(obs.log), "issued": sorted([i, e] for i, e in obs.issued), "nodeEpoch": dict(obs.nodeEpoch),
        "isPrimary": dict(obs.isPrimary), "fenced": dict(obs.fenced), "gen": obs.gen, "recorded": dict(obs.recorded),
    }


class Replay:
    """Runs one trace on a fresh Cluster (PostgreSQL pair) and the shared etcd quorum."""

    def __init__(self, tmp: Path, cluster_name: str, make_cluster, core_factory, authorize, revoke_leader, tag: str) -> None:
        self.tmp = tmp
        self.cluster_name = cluster_name
        self.pg = make_cluster(tmp / f"pg-{tag}")
        self.core_factory = core_factory  # (tmp, name, db_url, node) -> Core
        self.authorize = authorize  # (core, call) -> (status, body)
        self.revoke_leader = revoke_leader  # (cluster) -> None
        self.tag = tag
        self.db = self.pg.create_db(f"t{uuid.uuid4().hex[:6]}")
        self.pg.wait_caught_up()  # the standby must have the database before any promotion (the model's data is on both nodes)
        self.pg_bin = Path(os.environ.get("DPV_PG_BIN", "/opt/homebrew/opt/postgresql@16/bin"))
        self.dirs = {"n1": self.pg.p_dir, "n2": self.pg.s_dir}
        self.ports = {"n1": self.pg.p_port, "n2": self.pg.s_port}
        self.prim = "n1"  # the node that is the writable primary at the moment of a step, per the model's roles
        # The traces model expiry nowhere: a lease leaves the authority only by an explicit revocation or fence. The lease is therefore
        # long enough that no step can outlast it under load (the 3 s lease expired during replays on a loaded runner, run 46935034294).
        self.authority = fa.Authority(_endpoints(), cluster=cluster_name, ttl_seconds=120, timeout=3.0)
        self.authority.initialize()  # the operator's one-time step: the model's initial state has the fence record fenced (R-10)
        self.cores: dict[str, object] = {}
        self.model_epoch = 0
        self.real_to_model: dict[int, int] = {}
        self.model_to_real: dict[int, int] = {}
        self.holder = "none"
        self.node_epoch = {"n1": 0, "n2": 0}
        self.is_primary = {"n1": True, "n2": False}
        self.fenced = {"n1": False, "n2": False}
        self.issued: set[tuple[str, int]] = set()
        self.log: list[int] = []
        self.payloads: dict[str, dict] = {}  # model id -> signed execution authorization
        self.auth_to_model: dict[str, str] = {}
        self.calls = 0
        self.migrated = False
        self._db_cache = (0, [])
        ft.FencedTarget(self.url("n1")).install(SCHEMA_SQL)

    def close(self) -> None:
        """Release every process the replay started: the Cores, and the PostgreSQL pair (frozen processes are resumed first)."""
        for core in list(self.cores.values()):
            try:
                core.close()
            except Exception:  # noqa: BLE001
                pass
        self.cores.clear()
        for pid in _process_tree(self.pg.standby_pid()) if (self.pg.s_dir / "postmaster.pid").exists() else []:
            try:
                os.kill(pid, signal.SIGCONT)
            except ProcessLookupError:
                pass
        self.pg.stop()

    # --- helpers ----------------------------------------------------------------------------------------------------

    def url(self, node: str) -> str:
        return self.pg.url(self.ports[node], self.db)

    def fencer(self, node: str) -> LocalProcessFencer:
        return LocalProcessFencer(self.pg_bin, self.dirs[node], self.ports[node])

    def _real_holder(self):
        cur = self.authority.current()
        return cur

    def observe(self) -> Observed:
        cur = self._real_holder()
        real_epoch = cur[0] if cur else None
        holder_real = cur[1] if cur else "none"
        assert (real_epoch is None and self.holder == "none") or (real_epoch is not None and holder_real == self.holder), (
            f"authority disagrees with the replay: real holder {holder_real!r}, replay holder {self.holder!r}")
        if self._pg_running(self.prim):
            accepted_real = self._accepted_real()
            accepted = self.real_to_model.get(accepted_real, 0) if accepted_real else 0
            applied = []
            with psycopg.connect(self.url(self.prim), autocommit=True) as c:
                for (auth_id,) in c.execute("select authorization_id from fenced_mutations where resource = %s", (RESOURCE,)).fetchall():
                    applied.append(self.auth_to_model.get(auth_id, f"?{auth_id}"))
            self._db_cache = (accepted, applied)
        else:
            # No primary is running (the former primary is fenced and not yet replaced). Nothing can change the target in this window, so
            # the last value read is the state. It is checked again when the next primary is read.
            accepted, applied = self._db_cache
        return Observed(
            authEpoch=self.model_epoch, holder=self.holder, accepted=accepted, applied=applied, log=list(self.log),
            issued=[(i, e) for (i, e) in self.issued], nodeEpoch=dict(self.node_epoch), isPrimary=dict(self.is_primary),
            fenced=dict(self.fenced), gen=self.authority.fence_record()[0],
            recorded={n: self.authority.node_fenced(n) for n in NODES},
        )

    def _accepted_real(self):
        with psycopg.connect(self.url(self.prim), autocommit=True) as c:
            row = c.execute("select max_epoch from fenced_resource_epochs where resource = %s", (RESOURCE,)).fetchone()
        return int(row[0]) if row else 0

    def _core_running(self, node: str) -> bool:
        core = self.cores.get(node)
        return core is not None and core.proc.poll() is None

    def _check_physical(self):
        """The model's isPrimary and fenced must agree with the processes that are actually running."""
        for n in NODES:
            if self.fenced[n]:
                assert not self._pg_running(n), f"{n} is marked fenced but its postmaster is running"
            if not self.fenced[n] and self._pg_running(n):
                with psycopg.connect(self.url(n), autocommit=True) as c:
                    in_recovery = c.execute("select pg_is_in_recovery()").fetchone()[0]
                assert (not in_recovery) == self.is_primary[n], (
                    f"{n}: the database says in_recovery={in_recovery} but the replay says isPrimary={self.is_primary[n]}")

    def _pg_running(self, node: str) -> bool:
        pid_file = self.dirs[node] / "postmaster.pid"
        if not pid_file.exists():
            return False
        try:
            pid = int(pid_file.read_text().splitlines()[0])
            os.kill(pid, 0)
            return True
        except (ProcessLookupError, ValueError, IndexError):
            return False
        except PermissionError:
            return True

    # --- actions ---------------------------------------------------------------------------------------------------

    def do_acquire(self, n: str):
        if self.holder != "none":
            return "refused", "the authority is held"
        from test_fencing_core_dpv import _start_core  # noqa: PLC0415

        core = None
        try:
            first = not self.migrated
            core = _start_core(self.tmp, f"core-{self.tag}-{n}-{uuid.uuid4().hex[:4]}", self.url(n), self.cluster_name, n,
                               migrate=first, extra_env={"AIGOV_APPROVAL_ALLOW_LEGACY": "1"})
            self.migrated = True
        except RuntimeError as exc:
            return "refused", f"the Core did not start: {exc}"
        cur = self.authority.current()
        if cur is None or cur[1] != n:
            core.close()
            return "refused", "the Core started but the authority is not held by this node"
        self.cores[n] = core
        self.model_epoch += 1
        self.real_to_model[cur[0]] = self.model_epoch
        self.model_to_real[self.model_epoch] = cur[0]
        self.holder = n
        self.node_epoch[n] = self.model_epoch
        return "accepted", None

    def do_revoke(self):
        if self.holder == "none":
            return "refused", "no holder"
        self.authority.revoke_current()
        if self.authority.current() is not None:
            return "refused", "the lease was not revoked"
        self.holder = "none"
        return "accepted", None

    def do_fence(self, n: str):
        if self.fenced[n]:
            return "refused", "already fenced"
        core = self.cores.get(n)
        if core is not None:
            core.close()
            self.cores.pop(n, None)
        self.fencer(n).fence(n, deadline=20)
        self.fenced[n] = True
        return "accepted", None

    def do_promote(self, n: str):
        if self.is_primary[n]:
            return "refused", "already a primary"
        current = [m for m in NODES if self.is_primary[m]]
        try:
            fo.promote_candidate(pg_bin=self.pg_bin, candidate_dir=self.dirs[n], candidate_url=self.url(n), authority=self.authority,
                                 candidate_node=n, current_primaries=current, after_promote=lambda: self.pg_hand_over(n))
        except fo.ProcedureRefused as exc:
            return "refused", str(exc)[:160]
        except fa.PromotionRefused as exc:
            return "refused", str(exc)[:160]
        self.is_primary[n] = True
        self.prim = n
        return "accepted", None

    def do_record_fence(self, n: str):
        if not self.fenced[n]:
            return "refused", "the node is not physically stopped, so it cannot be recorded as fenced"
        self.authority.record_node_fenced(n)
        return "accepted", None

    def do_fence_begin(self):
        try:
            changed = self.authority.begin_fence()
        except fa.NotLeader as exc:
            return "refused", str(exc)[:160]
        return ("accepted", None) if changed else ("refused", "the record is not held")

    def do_fence_end(self):
        try:
            changed = self.authority.end_fence()
        except (fa.NotLeader, fa.FenceRequired) as exc:
            return "refused", f"{type(exc).__name__}: {str(exc)[:140]}"
        return ("accepted", None) if changed else ("refused", "the record is already fenced")

    def pg_hand_over(self, n: str):
        self.pg.hand_over(self.url(n))

    def do_rejoin(self, n: str):
        if not self.is_primary[n] or not self.fenced[n]:
            # Precondition violated: a running or unfenced node must not be rejoined. The implementation must refuse without touching
            # the data directory.
            before = _dir_fingerprint(self.dirs[n])
            try:
                fo.rejoin_as_standby(authority=self.authority, node=n, pg_bin=self.pg_bin, former_dir=self.dirs[n],
                                     former_port=self.ports[n], new_primary_url=self.url(self.prim),
                                     new_primary_port=self.ports[self.prim], promoted_timeline=fo.promoted_timeline(self.url(self.prim)))
            except Exception as exc:  # noqa: BLE001
                after = _dir_fingerprint(self.dirs[n])
                return ("refused", f"{type(exc).__name__}: {str(exc)[:120]}") if before == after else (
                    "refused-but-modified", "the rejoin refused, but it changed the data directory")
            return "accepted", "the rejoin of a node that was not fenced was accepted"
        fo.rejoin_as_standby(authority=self.authority, node=n, pg_bin=self.pg_bin, former_dir=self.dirs[n],
                             former_port=self.ports[n], new_primary_url=self.url(self.prim),
                             new_primary_port=self.ports[self.prim], promoted_timeline=fo.promoted_timeline(self.url(self.prim)))
        self.is_primary[n] = False
        self.fenced[n] = False
        return "accepted", None

    def do_issue(self, n: str, rid: str):
        # A Core that is still running is asked, whatever the replay's bookkeeping says: a stale Core must refuse on its own.
        if not self._core_running(n):
            return "refused", "the Core of this node is not running"
        call = f"call-{rid}-{uuid.uuid4().hex[:8]}"
        status, body = self.authorize(self.cores[n], call)
        auth = body.get("execution_authorization") if isinstance(body, dict) else None
        if status != 200 or not auth:
            return "refused", f"HTTP {status}"
        epoch_real = auth["payload"]["fencing_epoch"]
        self.issued.add((rid, self.real_to_model[epoch_real]))
        self.payloads[rid] = auth
        self.auth_to_model[auth["payload"]["authorization_id"]] = rid
        return "accepted", None

    def do_apply(self, rid: str, e: int):
        auth = self.payloads.get(rid)
        if auth is None:
            return "refused", "no authorization for this id"
        if not self._pg_running(self.prim):
            return "refused", "no primary is running to hold the target"
        payload = auth["payload"]
        target = ft.FencedTarget(self.url(self.prim))
        try:
            out = ft.execute(target, resource=RESOURCE, authorization_id=payload["authorization_id"],
                             epoch=payload["fencing_epoch"], key="k", value=rid, payload=payload)
        except ft.StaleEpoch as exc:
            return "refused", f"stale epoch: {exc}"[:160]
        if out.get("replayed"):
            # The target returns the recorded outcome and changes nothing. The model's Apply is disabled for an applied id.
            return "refused", "replayed: the recorded outcome is returned and nothing is applied"
        if out.get("applied"):
            self.log.append(self.real_to_model[payload["fencing_epoch"]])
            return "accepted", None
        return "refused", "not applied"

    def do_advance(self, e: int):
        real = self.model_to_real.get(e)
        if real is None:
            return "refused", "no such epoch"
        if not self._pg_running(self.prim):
            return "refused", "no primary is running to hold the target"
        before = self._accepted_real()
        stored = ft.FencedTarget(self.url(self.prim)).advance_epoch(RESOURCE, real)
        # Accepted only when the accepted epoch moved up. Returning the stored value without moving it is a refusal (the model's Advance
        # requires the epoch to be above the accepted one).
        if stored == real and real > before:
            return "accepted", None
        return "refused", f"accepted epoch stays at {before}"

    def do_crash(self, desc: str):
        former = self.prim
        before = self.observe()
        candidate = "n2" if former == "n1" else "n1"
        if "before its record" in desc:
            # Interrupted by the fencer, after the former primary's stop was confirmed, before its record is written.
            procedure_fencer = CrashAfterFence(self.fencer(former))
            authority = self.authority
        else:
            # Interrupted after the record is written, before the lease fence completes.
            procedure_fencer = self.fencer(former)
            authority = CrashAfterRecord(self.authority)
        try:
            fo.fence_former(authority=authority, former_node=former, former_fencer=procedure_fencer, revoke_former=lambda: None)
        except RuntimeError:
            pass
        return "unchanged", before


def _process_tree(pid: int) -> list[int]:
    from test_pg_failover_dpv import _process_tree as tree  # noqa: PLC0415

    return tree(pid)


def _dir_fingerprint(path: Path) -> tuple:
    entries = []
    for p in sorted(path.rglob("*")):
        if p.is_file() and p.name in ("postgresql.auto.conf", "standby.signal", "postmaster.pid"):
            entries.append((str(p.relative_to(path)), p.stat().st_mtime_ns, p.stat().st_size))
    return tuple(entries)


def _endpoints():
    from test_fencing_etcd_dpv import ENDPOINTS  # noqa: PLC0415

    return ENDPOINTS


def run_trace(replay: Replay, trace: dict) -> Result:
    res = Result(trace=trace["name"], steps=len(trace["steps"]))
    for k, step in enumerate(trace["steps"]):
        kind, action, expect, post = step["kind"], step["action"], step["expect"], step["post"]
        if kind == "crash":
            outcome, observed_before = replay.do_crash(action)
            observed = replay.observe()
            if _projection_of(observed) != _projection_of(observed_before) or _projection_of(observed) != post:
                res.divergences.append(Divergence(k, "state", "the interrupted procedure changed the state"))
            continue
        outcome, detail = _execute(replay, kind, action)
        observed = replay.observe()
        try:
            replay._check_physical()
        except AssertionError as exc:
            res.divergences.append(Divergence(k, "physical", str(exc)))
            break
        if outcome != expect:
            res.divergences.append(Divergence(k, "outcome", f"{action}: model expects {expect}, implementation {outcome}: {detail}"))
            break
        if _projection_of(observed) != post:
            diffs = {key: (post.get(key), _projection_of(observed).get(key)) for key in post if post.get(key) != _projection_of(observed).get(key)}
            res.divergences.append(Divergence(k, "state", f"after {action}: {diffs}"))
            break
    return res


def _execute(replay: Replay, kind: str, action: str):
    name, _, args = action.partition("(")
    args = args.rstrip(")")
    if action == "Revoke":
        return replay.do_revoke()
    if action == "FenceBegin":
        return replay.do_fence_begin()
    if action == "FenceEnd":
        return replay.do_fence_end()
    if name == "RecordFence":
        return replay.do_record_fence(args)
    if name == "Acquire":
        return replay.do_acquire(args)
    if name == "Fence":
        return replay.do_fence(args)
    if name == "Promote":
        return replay.do_promote(args)
    if name == "Rejoin":
        return replay.do_rejoin(args)
    if name == "Issue":
        node, rid = args.split(",")
        return replay.do_issue(node, rid)
    if name == "Apply":
        rid, e = args.split(",")
        return replay.do_apply(rid, int(e))
    if name == "Advance":
        return replay.do_advance(int(args))
    raise ValueError(f"no implementation mapping for {action}")
