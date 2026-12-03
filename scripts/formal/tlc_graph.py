"""Read TLC's reachable graph (exported by export_tlc_graph.py) and turn it into deterministic, labelled walks.

Every edge of the fencing model is labelled from the state change it makes (infer_label). Labels are unique per edge, so a sequence of
labels determines a unique walk from the initial state. A scenario is such a sequence, with two kinds of extra step:
  - probe: an action that must be DISABLED at that point (no edge with that label leaves the state). If the graph has the edge, the walk
    stops there and records the probe as an accepted step: the model then disagrees with the expectation, and the implementation must refuse.
  - crash: a marker for an interruption that is not a model action. The model state must not change across it.
"""

from __future__ import annotations

import gzip
import json
import re
from dataclasses import dataclass
from pathlib import Path

NODES = ("n1", "n2")


@dataclass(frozen=True)
class Node:
    holder: str
    authEpoch: int
    accepted: int
    applied: frozenset
    log: tuple
    issued: frozenset  # (id, epoch)
    nodeEpoch: tuple  # ((node, epoch), ...)
    isPrimary: tuple  # ((node, bool), ...)
    fenced: tuple  # ((node, bool), ...)
    gen: str  # the authority's fence record: fenced, held or fencing (R-10)
    recorded: tuple  # ((node, bool), ...): the per-node fence record (RecordFence, Promote, Rejoin)

    def d(self, name: str) -> dict:
        return dict(getattr(self, name))


def _fn(value: str) -> dict:
    pairs = re.findall(r"(\w+) :> ([^@)]+?)\s*(?:@@|\))", value)
    return {n: v.strip() for n, v in pairs}


def _set(value: str) -> list[str]:
    inner = value.strip()[1:-1].strip()
    return [] if not inner else [x.strip() for x in inner.split(",")]


def parse_state(text: str) -> Node:
    values = {}
    for line in text.split("\n"):
        line = line.strip()
        if not line:
            continue
        m = re.match(r"^/\\ (\w+) = (.*)$", line)
        if not m:
            raise ValueError(f"unparsed line {line!r}")
        values[m.group(1)] = m.group(2)
    issued = frozenset((p[0].strip(), int(p[1])) for p in (x.split(",") for x in re.findall(r"<<([^>]*)>>", values["issued"])))
    log_inner = values["log"].strip()[2:-2].strip()
    log = tuple(int(x) for x in log_inner.split(",")) if log_inner else ()
    ne = _fn(values["nodeEpoch"])
    ip = _fn(values["isPrimary"])
    fe = _fn(values["fenced"])
    return Node(
        holder=values["holder"].strip('"'),
        authEpoch=int(values["authEpoch"]),
        accepted=int(values["accepted"]),
        applied=frozenset(_set(values["applied"])),
        log=log,
        issued=issued,
        nodeEpoch=tuple((n, int(ne[n])) for n in NODES),
        isPrimary=tuple((n, ip[n] == "TRUE") for n in NODES),
        fenced=tuple((n, fe[n] == "TRUE") for n in NODES),
        gen=values["gen"].strip('"'),
        recorded=tuple((n, _fn(values["recorded"])[n] == "TRUE") for n in NODES),
    )


def infer_labels(prev: Node, nxt: Node) -> list[str]:
    """Every action label whose effect is exactly this state change. A correct model yields exactly one."""
    out = []
    if nxt.authEpoch == prev.authEpoch + 1 and prev.holder == "none" and nxt.holder != "none":
        out.append(f"Acquire({nxt.holder})")
    if prev.holder != "none" and nxt.holder == "none" and nxt.authEpoch == prev.authEpoch:
        out.append("Revoke")
    if prev.gen == "held" and nxt.gen == "fencing":
        out.append("FenceBegin")
    if prev.gen == "fencing" and nxt.gen == "fenced":
        out.append("FenceEnd")
    for n in NODES:
        if not prev.d("recorded")[n] and nxt.d("recorded")[n]:
            out.append(f"RecordFence({n})")
    for n in NODES:
        if not prev.d("fenced")[n] and nxt.d("fenced")[n]:
            out.append(f"Fence({n})")
        if not prev.d("isPrimary")[n] and nxt.d("isPrimary")[n]:
            out.append(f"Promote({n})")
        if prev.d("isPrimary")[n] and not nxt.d("isPrimary")[n]:
            out.append(f"Rejoin({n})")
    new_issued = nxt.issued - prev.issued
    for rid, e in new_issued:
        out.append(f"Issue({prev.holder},{rid})")
    new_applied = nxt.applied - prev.applied
    for rid in new_applied:
        out.append(f"Apply({rid},{nxt.log[-1]})")
    if nxt.accepted != prev.accepted and not new_applied:
        out.append(f"Advance({nxt.accepted})")
    return out


class Graph:
    def __init__(self, states: list[Node], edges: list[tuple[int, int]]) -> None:
        self.states = states
        self.out: dict[int, dict[str, int]] = {}
        self.ambiguous: list[tuple[int, int, list[str]]] = []
        for i, j in edges:
            labels = infer_labels(states[i], states[j])
            if len(labels) != 1:
                self.ambiguous.append((i, j, labels))
                continue
            self.out.setdefault(i, {})[labels[0]] = j
        incoming = {j for _, j in edges}
        roots = [i for i in range(len(states)) if i not in incoming]
        self.init = roots[0] if roots else 0

    def enabled(self, i: int, label: str) -> bool:
        return label in self.out.get(i, {})

    def step(self, i: int, label: str) -> int:
        return self.out[i][label]


def load_graph(path: Path) -> Graph:
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        doc = json.load(fh)
    states = [parse_state(t) for t in doc["states"]]
    return Graph(states, [tuple(e) for e in doc["edges"]])


def projection(node: Node, *, issued_known: frozenset | None = None) -> dict:
    """The observable state the implementation replay compares with after every step."""
    return {
        "authEpoch": node.authEpoch,
        "holder": node.holder,
        "accepted": node.accepted,
        "applied": sorted(node.applied),
        "log": list(node.log),
        "issued": sorted([i, e] for i, e in node.issued),
        "nodeEpoch": {n: v for n, v in node.nodeEpoch},
        "isPrimary": {n: v for n, v in node.isPrimary},
        "fenced": {n: v for n, v in node.fenced},
        "gen": node.gen,
        "recorded": {n: v for n, v in node.recorded},
    }
