"""Shared executable traces, generated from TLC's graph of FencedAuthority.tla, replayed against the real implementation (R06, R10).

Faithful traces: every model step must produce the model's outcome, and the real state after each step must equal the model's state.
Mutant traces (generated from graphs of deliberately weakened models): the implementation must diverge from the mutant at the step where the
mutant allows what the faithful model refuses. A mutant that the replay does not detect is a failure of the replay.

The traces are in formal/traces/. Their states come from TLC's own reachable graph (docs/evidence/formal/2026-12-01/), so each step is an
edge that TLC explored. The replay runs on real PostgreSQL, a real three-member etcd quorum, and real Core processes.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from test_fencing_core_dpv import _authority, _authorize, _revoke_leader, quorum  # noqa: F401
from test_pg_failover_dpv import Cluster
import shared_trace_replay as R

TRACES = Path(__file__).resolve().parents[2] / "formal" / "traces"
pytestmark = pytest.mark.skipif(not Path("/opt/homebrew/opt/postgresql@16/bin/pg_rewind").exists()
                                and not __import__("os").environ.get("DPV_PG_BIN"),
                                reason="set DPV_PG_BIN to a PostgreSQL 16 bin directory with pg_rewind")


def _traces(variant: str) -> dict:
    return {t["name"]: t for t in json.loads((TRACES / f"fencing-{variant}.json").read_text())["traces"]}


def _replay(tmp_path, quorum_name: str, trace: dict, tag: str) -> R.Result:
    replay = R.Replay(tmp_path, quorum_name, lambda root: Cluster(root, sync=True, hints=True), None, _authorize,
                      _revoke_leader, tag)
    try:
        return R.run_trace(replay, trace)
    finally:
        replay.close()


FAITHFUL = sorted(_traces("faithful"))


def test_faithful_traces_contain_only_actions_the_model_enables():
    for name, trace in _traces("faithful").items():
        refused = [st["action"] for st in trace["steps"] if st["kind"] == "do" and st["expect"] != "accepted"]
        assert refused == [], (name, refused)


@pytest.mark.parametrize("name", FAITHFUL)
def test_faithful_trace_is_reproduced_step_by_step(tmp_path, quorum, name):  # noqa: F811
    trace = _traces("faithful")[name]
    result = _replay(tmp_path, quorum, trace, "f")
    assert result.divergences == [], [(d.step, d.kind, d.detail) for d in result.divergences]


def _probe_index(trace: dict) -> int:
    """The step where the mutant allows what the faithful model refuses: an accepted probe, which ends the trace."""
    hits = [s["index"] for s in trace["steps"] if s["kind"] == "probe" and s["expect"] == "accepted"]
    assert len(hits) == 1, f"expected one accepted probe, found {hits}"
    return hits[0]


@pytest.mark.parametrize("variant,name", [
    ("m1", "stale_mutation_refused_at_the_target"),
    ("m2", "takeover_before_the_lease_fence_is_refused"),
    ("m3", "promotion_without_record_is_refused"),
    ("m4", "record_without_physical_fence_is_refused"),
])
def test_a_mutant_is_detected_at_exactly_the_step_the_faithful_model_refuses(tmp_path, quorum, variant, name):  # noqa: F811
    """Negative control. The mutant's trace allows a step; the implementation must refuse it, and the replay must say so at that step."""
    trace = _traces(variant)[name]
    result = _replay(tmp_path, quorum, trace, variant)
    assert result.divergences, f"the replay did not detect mutant {variant} on {name}"
    first = result.divergences[0]
    assert first.kind == "outcome" and first.step == _probe_index(trace), (first.kind, first.step, first.detail)
    assert "model expects accepted" in first.detail and "implementation refused" in first.detail, first.detail


def test_a_rejoin_of_a_running_primary_is_refused_and_changes_nothing(tmp_path, quorum):  # noqa: F811
    """Regression for the defect found by the replay: rejoin_as_standby wrote standby.signal and replication settings into a running
    primary's data directory before refusing. It must now refuse before any write."""
    from aigov_py import failover as fo

    c = Cluster(tmp_path / "pg-rejoin", sync=True, hints=True)
    try:
        before = (c.p_dir / "postgresql.auto.conf").read_bytes()
        with pytest.raises(fo.ProcedureRefused, match="still running"):
            fo.rejoin_as_standby(authority=_authority(quorum), node="n1", pg_bin=Path(os.environ.get("DPV_PG_BIN", "/opt/homebrew/opt/postgresql@16/bin")), former_dir=c.p_dir,
                                 former_port=c.p_port, new_primary_url=c.url(c.s_port, "postgres"), new_primary_port=c.s_port,
                                 promoted_timeline=1)
        assert (c.p_dir / "postgresql.auto.conf").read_bytes() == before
        assert not (c.p_dir / "standby.signal").exists()
    finally:
        c.stop()
