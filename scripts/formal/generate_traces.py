#!/usr/bin/env python3
"""Generate shared executable traces from TLC's reachable graph for one scenario file and one model variant.

Each trace is a walk along the graph's labelled edges. A "do" step must be an edge of the graph; its expected outcome is "accepted", and
its post-state is the graph's state. A "probe" step must be disabled in the graph (expected "refused", the walk continues) or enabled (the
walk records an accepted probe and stops: the variant allows what the faithful model refuses). A "crash" step is an interruption that is
not a model action: the state must not change across it.

Usage: generate_traces.py <scenarios.json> <graph.json.gz> <variant name> <out.json>
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import tlc_graph as T  # noqa: E402


def walk(graph: T.Graph, scenario: dict) -> dict:
    cur = graph.init
    steps = []
    divergence = False
    for k, step in enumerate(scenario["steps"]):
        if "do" in step:
            label = step["do"]
            if graph.enabled(cur, label):
                cur = graph.step(cur, label)
                steps.append({"index": k, "kind": "do", "action": label, "expect": "accepted", "post": T.projection(graph.states[cur])})
            else:
                steps.append({"index": k, "kind": "do", "action": label, "expect": "refused", "post": T.projection(graph.states[cur])})
        elif "probe" in step:
            label = step["probe"]
            if graph.enabled(cur, label):
                nxt = graph.step(cur, label)
                steps.append({"index": k, "kind": "probe", "action": label, "expect": "accepted", "post": T.projection(graph.states[nxt])})
                divergence = True  # the faithful model refuses this step; this variant allows it. The walk stops here.
                break
            steps.append({"index": k, "kind": "probe", "action": label, "expect": "refused", "post": T.projection(graph.states[cur])})
        elif "crash" in step:
            steps.append({"index": k, "kind": "crash", "action": step["crash"], "expect": "unchanged", "post": T.projection(graph.states[cur])})
        else:
            raise ValueError(f"unknown step {step}")
    return {"name": scenario["name"], "purpose": scenario["purpose"], "steps": steps, "ends_at_divergence": divergence}


def main(argv: list[str]) -> int:
    if len(argv) != 4:
        print(__doc__)
        return 2
    spec = json.loads(Path(argv[0]).read_text(encoding="utf-8"))
    graph = T.load_graph(Path(argv[1]))
    if graph.ambiguous:
        raise SystemExit(f"{len(graph.ambiguous)} transitions have no unique label; the labelling is not trustworthy")
    traces = [walk(graph, sc) for sc in spec["scenarios"]]
    doc = {"model": spec["model"], "variant": argv[2], "graph": Path(argv[1]).name, "constants": spec["constants"],
           "graph_states": len(graph.states), "traces": traces}
    Path(argv[3]).write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    for t in traces:
        print(f"{argv[2]:12s} {t['name']:52s} steps={len(t['steps']):2d} divergence={t['ends_at_divergence']}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
