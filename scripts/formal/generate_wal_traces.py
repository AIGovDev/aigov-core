#!/usr/bin/env python3
"""WalAck traces from TLC's graph. Usage: generate_wal_traces.py <scenarios.json> <graph.json.gz> <out.json>

Labels come from the state change: Commit, StandbyFlush, Freeze, Resume, Release, Timeout. A probe is disabled in the graph (expected
refused) or enabled (the walk stops there and the trace records the accepted probe, which the faithful model refuses).
"""

from __future__ import annotations

import gzip
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class St:
    primaryLsn: int
    standbyFlush: int
    standbyUp: bool
    commitLsn: int
    released: bool
    refused: bool


def parse(text: str) -> St:
    v = dict(re.findall(r"^/\\ (\w+) = (\S+)", text, flags=re.M))
    b = lambda x: x == "TRUE"  # noqa: E731
    return St(int(v["primaryLsn"]), int(v["standbyFlush"]), b(v["standbyUp"]), int(v["commitLsn"]), b(v["released"]), b(v["refused"]))


def label(p: St, n: St) -> list[str]:
    out = []
    if p.commitLsn == 0 and n.commitLsn > 0:
        out.append("Commit")
    if n.standbyFlush == p.standbyFlush + 1:
        out.append("StandbyFlush")
    if p.standbyUp and not n.standbyUp:
        out.append("Freeze")
    if not p.standbyUp and n.standbyUp:
        out.append("Resume")
    if not p.released and n.released:
        out.append("Release")
    if not p.refused and n.refused:
        out.append("Timeout")
    return out


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__)
        return 2
    spec = json.loads(Path(argv[0]).read_text(encoding="utf-8"))
    doc = json.loads(gzip.open(argv[1], "rt", encoding="utf-8").read())
    states = [parse(t) for t in doc["states"]]
    out: dict[int, dict[str, int]] = {}
    for i, j in doc["edges"]:
        if i == j:
            continue
        labels = label(states[i], states[j])
        assert len(labels) == 1, (i, j, labels)
        out.setdefault(i, {})[labels[0]] = j
    init = [i for i, s in enumerate(states) if s == St(0, 0, True, 0, False, False)]
    assert len(init) == 1, init
    traces = []
    for sc in spec["scenarios"]:
        cur, steps, div = init[0], [], False
        for k, step in enumerate(sc["steps"]):
            if "do" in step:
                lab = step["do"]
                assert lab in out.get(cur, {}), f"{sc['name']}: {lab} is not an edge at step {k}"
                cur = out[cur][lab]
                steps.append({"index": k, "kind": "do", "action": lab, "expect": "accepted", "post": vars(states[cur])})
            else:
                lab = step["probe"]
                if lab in out.get(cur, {}):
                    nxt = out[cur][lab]
                    steps.append({"index": k, "kind": "probe", "action": lab, "expect": "accepted", "post": vars(states[nxt])})
                    div = True
                    break
                steps.append({"index": k, "kind": "probe", "action": lab, "expect": "refused", "post": vars(states[cur])})
        traces.append({"name": sc["name"], "purpose": sc["purpose"], "steps": steps, "ends_at_divergence": div})
    Path(argv[2]).write_text(json.dumps({"model": spec["model"], "constants": spec["constants"], "traces": traces}, indent=1, sort_keys=True) + "\n",
                             encoding="utf-8")
    for t in traces:
        print(f"{t['name']:45s} " + " ".join(f"{s['action']}={s['expect']}" for s in t["steps"]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
