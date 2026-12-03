"""Infrastructure fencing with real PostgreSQL processes. The reference fencer physically stops the former primary and confirms the stop.

Faults are injected through a wrapper around the reference fencer, and each fault is named for what it simulates: a fencing command that
fails, a control channel that is partitioned, a confirmation that arrives late, and a former primary that is started again after being
fenced. The wrapper is test-only; the contract under test is the interface, not any one provider.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import psycopg
import pytest

from test_failover_cycle_dpv import BIN, _authority, _revoke_leader  # noqa: F401
from test_failover_scenarios_dpv import _wait_received  # noqa: F401
from test_fencing_core_dpv import quorum  # noqa: F401
from test_pg_failover_dpv import Cluster

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python" / "aigov_py"))
import failover as fo  # noqa: E402
import infra_fencing as inf  # noqa: E402

pytestmark = pytest.mark.skipif(not (BIN / "pg_ctl").exists(), reason="set DPV_PG_BIN")


class FaultyFencer(inf.InfraFencer):
    """Wraps the reference fencer. Each mode simulates one provider fault.

    - command_fails: the provider rejects the fencing command.
    - partition: the control channel to the provider is down; the command never arrives.
    - delayed: the stop happens, but its confirmation becomes visible only after ``late_polls`` observations. The procedure must wait for it
      within the deadline, and refuse if it does not arrive.
    - ineffective: the command is accepted but nothing stops the node; the confirmation must observe that the node is still running.
    """

    def __init__(self, inner: inf.LocalProcessFencer, mode: str, late_polls: int = 0) -> None:
        self.inner = inner
        self.mode = mode
        self.late_polls = late_polls
        self.polls = 0

    def fence(self, node: str, deadline: float = 30.0):
        if self.mode == "command_fails":
            raise inf.FencingUnconfirmed(f"{node}: the fencing command was rejected by the provider")
        if self.mode == "partition":
            raise inf.FencingUnconfirmed(f"{node}: the control channel to the fencing provider is partitioned")
        if self.mode == "ineffective":
            return self.confirm(node)  # accepted, but nothing is stopped; confirm must see the running node
        if self.mode == "delayed":
            if self.inner._live_pid() is not None:
                subprocess.run([str(BIN / "pg_ctl"), "stop", "-D", str(self.inner.data_dir), "-m", "immediate", "-w"],
                               capture_output=True, timeout=60)
            import time

            end = time.time() + deadline
            last = None
            while time.time() < end:
                try:
                    return self.confirm(node)
                except inf.FencingUnconfirmed as exc:
                    last = exc
                    time.sleep(0.2)
            raise inf.FencingUnconfirmed(f"fencing of {node} was not confirmed within {deadline} s: {last}")
        return self.inner.fence(node, deadline=deadline)

    def confirm(self, node: str):
        if self.mode == "delayed":
            self.polls += 1
            if self.polls <= self.late_polls:
                raise inf.FencingUnconfirmed(f"{node}: confirmation not yet visible")
        return self.inner.confirm(node)


def _is_running(data_dir: Path) -> bool:
    return subprocess.run([str(BIN / "pg_ctl"), "status", "-D", str(data_dir)], capture_output=True).returncode == 0


def _standby_setup(tmp_path, quorum_name=None):  # noqa: ARG001
    c = Cluster(tmp_path / "pg", sync=False, hints=True)
    db = c.create_db("infra")
    primary_url = c.url(c.p_port, db)
    with psycopg.connect(primary_url, autocommit=True) as conn:
        conn.execute("create table if not exists marks (k text)")
        conn.execute("insert into marks values ('before')")
    c.wait_caught_up()
    return c, db, primary_url


def test_a_confirmed_stop_precedes_promotion(tmp_path, quorum):  # noqa: F811
    c, db, primary_url = _standby_setup(tmp_path)
    try:
        fencer = inf.LocalProcessFencer(BIN, c.p_dir, c.p_port)
        fo.fence_and_promote(authority=_authority(quorum), candidate_node="standby", current_primaries=["old"], pg_bin=BIN, candidate_dir=c.s_dir, candidate_url=c.url(c.s_port, db),
                             revoke_former=lambda: _authority(quorum).revoke_current(), former_fencer=fencer, former_node="old")
        assert not _is_running(c.p_dir), "the former primary must be physically stopped before promotion"
        assert fencer.confirm("old").port_refused
        assert fo.received_timeline(c.url(c.s_port, db)) is None  # the promoted server is no longer a standby
        with psycopg.connect(c.url(c.s_port, db), autocommit=True) as conn:
            assert conn.execute("select pg_is_in_recovery()").fetchone()[0] is False
    finally:
        c.stop()


def test_a_failed_fencing_command_refuses_promotion(tmp_path, quorum):  # noqa: F811
    c, db, _ = _standby_setup(tmp_path)
    try:
        fencer = FaultyFencer(inf.LocalProcessFencer(BIN, c.p_dir, c.p_port), "command_fails")
        with pytest.raises(inf.FencingUnconfirmed):
            fo.fence_and_promote(authority=_authority(quorum), candidate_node="standby", current_primaries=["old"], pg_bin=BIN, candidate_dir=c.s_dir, candidate_url=c.url(c.s_port, db),
                                 revoke_former=lambda: _authority(quorum).revoke_current(), former_fencer=fencer, former_node="old")
        with psycopg.connect(c.url(c.s_port, db), autocommit=True) as conn:
            assert conn.execute("select pg_is_in_recovery()").fetchone()[0] is True, "nothing may be promoted without a confirmed fence"
    finally:
        c.stop()


def test_a_partitioned_control_channel_refuses_promotion(tmp_path, quorum):  # noqa: F811
    c, db, _ = _standby_setup(tmp_path)
    try:
        fencer = FaultyFencer(inf.LocalProcessFencer(BIN, c.p_dir, c.p_port), "partition")
        with pytest.raises(inf.FencingUnconfirmed, match="partitioned"):
            fo.fence_and_promote(authority=_authority(quorum), candidate_node="standby", current_primaries=["old"], pg_bin=BIN, candidate_dir=c.s_dir, candidate_url=c.url(c.s_port, db),
                                 revoke_former=lambda: _authority(quorum).revoke_current(), former_fencer=fencer, former_node="old")
        with psycopg.connect(c.url(c.s_port, db), autocommit=True) as conn:
            assert conn.execute("select pg_is_in_recovery()").fetchone()[0] is True
    finally:
        c.stop()


def test_a_delayed_confirmation_is_accepted_within_the_deadline_and_refused_beyond_it(tmp_path, quorum):  # noqa: F811
    c, db, _ = _standby_setup(tmp_path)
    try:
        late_ok = FaultyFencer(inf.LocalProcessFencer(BIN, c.p_dir, c.p_port), "delayed", late_polls=3)
        fo.fence_and_promote(authority=_authority(quorum), candidate_node="standby", current_primaries=["old"], pg_bin=BIN, candidate_dir=c.s_dir, candidate_url=c.url(c.s_port, db),
                             revoke_former=lambda: _authority(quorum).revoke_current(), former_fencer=late_ok, former_node="old",
                             deadline=30.0)
        assert not _is_running(c.p_dir)
    finally:
        c.stop()


def test_a_confirmation_that_never_arrives_is_refused_at_the_deadline(tmp_path, quorum):  # noqa: F811
    c, db, _ = _standby_setup(tmp_path)
    try:
        never = FaultyFencer(inf.LocalProcessFencer(BIN, c.p_dir, c.p_port), "delayed", late_polls=10**9)
        with pytest.raises(inf.FencingUnconfirmed, match="not confirmed within"):
            fo.fence_and_promote(authority=_authority(quorum), candidate_node="standby", current_primaries=["old"], pg_bin=BIN, candidate_dir=c.s_dir, candidate_url=c.url(c.s_port, db),
                                 revoke_former=lambda: _authority(quorum).revoke_current(), former_fencer=never, former_node="old",
                                 deadline=2.0)
    finally:
        c.stop()


def test_a_stale_primary_started_again_before_promotion_is_fenced_again_and_confirmed(tmp_path, quorum):  # noqa: F811
    """A restarted former primary is not trusted: the procedure stops it again and confirms the stop before promoting."""
    c, db, _ = _standby_setup(tmp_path)
    try:
        fencer = inf.LocalProcessFencer(BIN, c.p_dir, c.p_port)
        fencer.fence("old")
        # C locale: a postmaster started under an unusable locale refuses to start on macOS.
        subprocess.run([str(BIN / "pg_ctl"), "start", "-D", str(c.p_dir), "-l", str(tmp_path / "stale.log"), "-w"],
                       capture_output=True, timeout=120, check=True, env={**os.environ, "LC_ALL": "C", "LANG": "C"})
        with pytest.raises(inf.FencingUnconfirmed, match="still running"):
            fencer.confirm("old")
        fo.fence_and_promote(authority=_authority(quorum), candidate_node="standby", current_primaries=["old"], pg_bin=BIN, candidate_dir=c.s_dir, candidate_url=c.url(c.s_port, db),
                             revoke_former=lambda: _authority(quorum).revoke_current(), former_fencer=fencer, former_node="old")
        assert not _is_running(c.p_dir), "the restarted former primary must be stopped again"
    finally:
        c.stop()


def test_a_fence_that_stops_nothing_is_refused_because_the_node_is_still_running(tmp_path, quorum):  # noqa: F811
    c, db, _ = _standby_setup(tmp_path)
    try:
        ineffective = FaultyFencer(inf.LocalProcessFencer(BIN, c.p_dir, c.p_port), "ineffective")
        with pytest.raises(inf.FencingUnconfirmed, match="still running"):
            fo.fence_and_promote(authority=_authority(quorum), candidate_node="standby", current_primaries=["old"], pg_bin=BIN, candidate_dir=c.s_dir, candidate_url=c.url(c.s_port, db),
                                 revoke_former=lambda: _authority(quorum).revoke_current(), former_fencer=ineffective, former_node="old",
                                 deadline=2.0)
        with psycopg.connect(c.url(c.s_port, db), autocommit=True) as conn:
            assert conn.execute("select pg_is_in_recovery()").fetchone()[0] is True
        assert _is_running(c.p_dir)
    finally:
        c.stop()


def test_an_interrupted_promotion_fences_again_idempotently(tmp_path, quorum):  # noqa: F811
    c, db, _ = _standby_setup(tmp_path)
    try:
        fencer = inf.LocalProcessFencer(BIN, c.p_dir, c.p_port)
        fencer.fence("old")  # the first run fenced, then was interrupted before promotion
        # The rerun fences again: already stopped, so the confirmation passes without stopping anything again.
        fo.fence_and_promote(authority=_authority(quorum), candidate_node="standby", current_primaries=["old"], pg_bin=BIN, candidate_dir=c.s_dir, candidate_url=c.url(c.s_port, db),
                             revoke_former=lambda: _authority(quorum).revoke_current(), former_fencer=fencer, former_node="old")
        assert not _is_running(c.p_dir)
    finally:
        c.stop()
