#!/usr/bin/env python3
"""Convert a TLC state-graph dump (``-dump dot``) into a compact JSON document that the Python model tests read.

Output: {"model": ..., "states": [<state text>...], "edges": [[i, j], ...]}. State texts are TLC's own rendering of every variable.
Usage: export_tlc_graph.py <states.dot> <model name> <output.json.gz>
"""

from __future__ import annotations

import gzip
import json
import re
import sys

LABEL = re.compile(r'label="((?:[^"\\]|\\.)*)"')


def _unescape(raw: str) -> str:
    out, i = [], 0
    while i < len(raw):
        c = raw[i]
        if c == "\\" and i + 1 < len(raw):
            nxt = raw[i + 1]
            out.append({"n": "\n", '"': '"', "\\": "\\"}.get(nxt, nxt))
            i += 2
        else:
            out.append(c)
            i += 1
    return "".join(out)


def export(dot_path: str, model: str, out_path: str) -> dict:
    """Two passes: TLC writes an edge before the label of its target state, so labels are collected first."""
    lines = [ln.strip() for ln in open(dot_path, encoding="utf-8")]
    ids: dict[str, int] = {}
    states: list[str] = []
    for line in lines:
        m = re.match(r"^(-?\d+)\s*\[", line)
        if m and "label=" in line:
            sid = m.group(1)
            if sid in ids:
                raise ValueError(f"state {sid} is labelled twice")
            ids[sid] = len(states)
            states.append(_unescape(LABEL.search(line).group(1)))
    edges: set[tuple[int, int]] = set()
    for line in lines:
        e = re.match(r"^(-?\d+)\s*->\s*(-?\d+)", line)
        if e:
            src, dst = e.group(1), e.group(2)
            if src not in ids or dst not in ids:
                raise ValueError(f"edge {src} -> {dst} refers to an unlabelled state")
            edges.add((ids[src], ids[dst]))
    doc = {"model": model, "states": states, "edges": [list(x) for x in sorted(edges)]}
    with gzip.open(out_path, "wt", encoding="utf-8") as fh:
        json.dump(doc, fh, separators=(",", ":"))
    return {"states": len(states), "edges": len(edges)}


if __name__ == "__main__":
    if len(sys.argv) != 4:
        print(__doc__)
        sys.exit(2)
    print(export(sys.argv[1], sys.argv[2], sys.argv[3]))
