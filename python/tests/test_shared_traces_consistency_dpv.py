"""The committed trace files are exactly what the generators produce from the committed TLC graphs (R06, R10).

A trace file that drifts from its graph, or a graph that no longer matches its model, fails here. Regeneration is deterministic: the
generators read only the graph and the scenario file.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GRAPHS = ROOT / "docs" / "evidence" / "formal" / "2026-12-01"
FENCING_GRAPHS = ROOT / "docs" / "evidence" / "formal" / "2026-12-02"  # the fencing model with the per-node fence record (R-10)
# The approval graph was re-exported after RotateKey, RevokeKey, ActivatePolicy and TransferAuthority were replayed (R-9).
APPROVAL_GRAPH = ROOT / "docs" / "evidence" / "formal" / "2026-12-02" / "ApprovalLedger-graph.json.gz"
TRACES = ROOT / "formal" / "traces"
SCRIPTS = ROOT / "scripts" / "formal"


def _regenerate(args: list[str], out: Path) -> dict:
    subprocess.run([sys.executable, *args, str(out)], check=True, capture_output=True, text=True)
    return json.loads(out.read_text(encoding="utf-8"))


def test_fencing_traces_regenerate_from_their_graphs(tmp_path):
    for variant in ("faithful", "m1", "m2", "m3", "m4"):
        out = tmp_path / f"fencing-{variant}.json"
        fresh = _regenerate([str(SCRIPTS / "generate_traces.py"), str(TRACES / "fencing-scenarios.json"),
                             str(FENCING_GRAPHS / f"FencedAuthority-abc-{variant}.json.gz"), variant], out)
        committed = json.loads((TRACES / f"fencing-{variant}.json").read_text(encoding="utf-8"))
        assert fresh == committed, variant


def test_approval_traces_regenerate_from_their_graph(tmp_path):
    out = tmp_path / "approval-faithful.json"
    fresh = _regenerate([str(SCRIPTS / "generate_ledger_traces.py"), str(TRACES / "approval-scenarios.json"),
                         str(APPROVAL_GRAPH)], out)
    committed = json.loads((TRACES / "approval-faithful.json").read_text(encoding="utf-8"))
    assert fresh == committed


def test_wal_traces_regenerate_from_their_graphs(tmp_path):
    for variant, graph in (("faithful", "WalAck-graph.json.gz"), ("mut", "WalAckMut-graph.json.gz")):
        out = tmp_path / f"wal-{variant}.json"
        fresh = _regenerate([str(SCRIPTS / "generate_wal_traces.py"), str(TRACES / "wal-scenarios.json"), str(GRAPHS / graph)], out)
        committed = json.loads((TRACES / f"wal-{variant}.json").read_text(encoding="utf-8"))
        assert fresh == committed, variant
