#!/usr/bin/env python3
"""Generate ApprovalLedger traces from TLC's graph. Usage: generate_ledger_traces.py <scenarios.json> <graph.json.gz> <out.json>

Steps: "do" (an edge of the graph, expected accepted) and "probe" (a model action that is disabled, expected refused; an enabled probe
ends the trace, and records the action the faithful model refuses; the retry probes have predicate semantics, see ledger_graph.py).
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ledger_graph as L  # noqa: E402


def _args(label: str) -> list[str]:
    return re.match(r"^\w+\((.*)\)$", label).group(1).split(",")


def walk(graph: L.Graph, initial: dict, scenario: dict) -> dict:
    cur = graph.init_where(lambda s: s.leader == initial["leader"] and s.epoch == initial["epoch"]
                           and s.policyRevision == initial["policyRevision"] and s.activeKey == initial["activeKey"]
                           and not s.consumed and not s.issued and not s.revokedKeys and not s.revokedApprovals)
    steps, divergence = [], False
    for k, step in enumerate(scenario["steps"]):
        if "do" in step:
            label = step["do"]
            if not graph.enabled(cur, label):
                raise SystemExit(f"{scenario['name']}: do-step {label} is not an edge of the graph at step {k}")
            cur = graph.step(cur, label)
            steps.append({"index": k, "kind": "do", "action": label, "expect": "accepted", "post": L.projection(graph.states[cur])})
            continue
        label = step["probe"]
        if label.startswith("RetrySame("):
            n, t, r, a, b = _args(label)
            if L.retry_same_enabled(graph.states[cur], n, t, r, a, b):
                steps.append({"index": k, "kind": "probe", "action": label, "expect": "duplicate", "post": L.projection(graph.states[cur])})
            elif L.retry_same_stale(graph.states[cur], n, t, r, a, b):
                steps.append({"index": k, "kind": "probe", "action": label, "expect": "refused", "post": L.projection(graph.states[cur])})
            else:
                steps.append({"index": k, "kind": "probe", "action": label, "expect": "not-applicable", "post": L.projection(graph.states[cur])})
        elif label.startswith("RejectDifferentRetry("):
            r, b = _args(label)
            if L.reject_different_retry_enabled(graph.states[cur], r, b):
                steps.append({"index": k, "kind": "probe", "action": label, "expect": "refused", "post": L.projection(graph.states[cur])})
            else:
                steps.append({"index": k, "kind": "probe", "action": label, "expect": "not-applicable", "post": L.projection(graph.states[cur])})
        else:
            if graph.enabled(cur, label):
                nxt = graph.step(cur, label)
                steps.append({"index": k, "kind": "probe", "action": label, "expect": "accepted", "post": L.projection(graph.states[nxt])})
                divergence = True
                break
            steps.append({"index": k, "kind": "probe", "action": label, "expect": "refused", "post": L.projection(graph.states[cur])})
    return {"name": scenario["name"], "purpose": scenario["purpose"], "steps": steps, "ends_at_divergence": divergence}


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__)
        return 2
    spec = json.loads(Path(argv[0]).read_text(encoding="utf-8"))
    graph = L.build_graph(L.load(Path(argv[1])))
    if graph.ambiguous:
        raise SystemExit(f"{len(graph.ambiguous)} transitions have no unique label")
    traces = [walk(graph, spec["initial"], sc) for sc in spec["scenarios"]]
    Path(argv[2]).write_text(json.dumps({"model": spec["model"], "constants": spec["constants"], "traces": traces}, indent=1, sort_keys=True) + "\n",
                             encoding="utf-8")
    for t in traces:
        print(f"{t['name']:70s} steps={len(t['steps'])} expects={[s['expect'] for s in t['steps']]}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
