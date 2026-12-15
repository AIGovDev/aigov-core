"""Traces for formal/ApprovalLedger.tla from TLC's reachable graph (R06, R10).

Two kinds of model action:
  - state-changing actions (Acquire, TransferAuthority, LoseAuthority, ActivatePolicy, RotateKey, RevokeKey, RevokeApproval, Authorize)
    are edges of the graph; each edge is labelled from the change it makes, exactly as in the fencing adapter;
  - retry actions (RetrySame, RejectDifferentRetry) change nothing, so the graph has no edge for them. They are probes whose enabledness is
    a predicate on the state (the authorizations recorded so far). A probe that is enabled expects the implementation's answer for that
    retry: a duplicate of the recorded authorization (RetrySame) or a refusal (RejectDifferentRetry). A probe that is not enabled expects
    nothing, because the request would be a first issuance, which the walk does not exercise.

Authorize probes (a state-changing action probed while disabled) expect a refusal, and are only used where the request id is new, so a
refusal is the only correct answer.
"""

from __future__ import annotations

import gzip
import json
import re
from dataclasses import dataclass
from pathlib import Path

NO_LEADER = "__no_leader__"


@dataclass(frozen=True)
class Rec:
    epoch: int
    request: str
    tenant: str
    approval: str
    binding: str
    policy: str
    key: str
    node: str


@dataclass(frozen=True)
class Node:
    leader: str
    epoch: int
    policyRevision: str
    activeKey: str
    revokedKeys: frozenset
    revokedApprovals: frozenset
    consumed: frozenset
    issued: frozenset
    ledger: frozenset  # of Rec
    authorizations: frozenset  # of Rec


def _strings(value: str) -> list[str]:
    return re.findall(r'"([^"]*)"', value)


def _set_of_strings(value: str) -> frozenset:
    return frozenset(_strings(value))


def _records(value: str) -> frozenset:
    out = []
    for block in re.findall(r"\[(.*?)\]", value, flags=re.S):
        fields = dict(re.findall(r"(\w+) \|-> (\"[^\"]*\"|\d+)", block))
        if not fields:
            continue
        out.append(Rec(
            epoch=int(fields["epoch"]), request=fields["request"].strip('"'), tenant=fields["tenant"].strip('"'),
            approval=fields["approval"].strip('"'), binding=fields["binding"].strip('"'), policy=fields["policy"].strip('"'),
            key=fields["key"].strip('"'), node=fields["node"].strip('"'),
        ))
    return frozenset(out)


def parse_state(text: str) -> Node:
    values: dict[str, str] = {}
    lines = re.split(r"\n(?=/\\ )", text.replace("\\n", "\n"))
    for line in lines:
        line = line.strip()
        if not line:
            continue
        m = re.match(r"^/\\ (\w+) = (.*)$", line, flags=re.S)
        if not m:
            raise ValueError(f"unparsed line {line[:60]!r}")
        values[m.group(1)] = m.group(2)
    return Node(
        leader=_strings(values["leader"])[0],
        epoch=int(values["epoch"]),
        policyRevision=_strings(values["policyRevision"])[0],
        activeKey=_strings(values["activeKey"])[0],
        revokedKeys=_set_of_strings(values["revokedKeys"]),
        revokedApprovals=_set_of_strings(values["revokedApprovals"]),
        consumed=_set_of_strings(values["consumed"]),
        issued=_set_of_strings(values["issued"]),
        ledger=_records(values["ledger"]),
        authorizations=_records(values["authorizations"]),
    )


def infer_labels(prev: Node, nxt: Node) -> list[str]:
    out = []
    if prev.leader == NO_LEADER and nxt.leader != NO_LEADER and nxt.epoch == prev.epoch + 1:
        out.append(f"Acquire({nxt.leader})")
    if prev.leader not in (NO_LEADER, nxt.leader) and nxt.leader != NO_LEADER and nxt.epoch == prev.epoch + 1:
        out.append(f"TransferAuthority({nxt.leader})")
    if prev.leader != NO_LEADER and nxt.leader == NO_LEADER and nxt.epoch == prev.epoch:
        out.append("LoseAuthority")
    if prev.policyRevision != nxt.policyRevision:
        out.append(f"ActivatePolicy({nxt.policyRevision})")
    if prev.activeKey != nxt.activeKey:
        out.append(f"RotateKey({nxt.activeKey})")
    for k in nxt.revokedKeys - prev.revokedKeys:
        out.append(f"RevokeKey({k})")
    for a in nxt.revokedApprovals - prev.revokedApprovals:
        out.append(f"RevokeApproval({a})")
    new_recs = nxt.ledger - prev.ledger
    for rec in new_recs:
        out.append(f"Authorize({rec.node},{rec.tenant},{rec.request},{rec.approval},{rec.binding})")
    return out


class Graph:
    def __init__(self, states: list[Node], edges: list[tuple[int, int]]) -> None:
        self.states = states
        self.out: dict[int, dict[str, int]] = {}
        self.ambiguous = []
        for i, j in edges:
            if i == j:
                continue  # a stutter: RetrySame and RejectDifferentRetry leave the state unchanged (see the module docstring)
            labels = infer_labels(states[i], states[j])
            if len(labels) != 1:
                self.ambiguous.append((i, j, labels))
                continue
            self.out.setdefault(i, {})[labels[0]] = j
        # The initial states are not roots: ActivatePolicy and RotateKey can return to them. The scenario selects its initial state.

    def init_where(self, pred) -> int:
        cands = [i for i in range(len(self.states)) if pred(self.states[i])]
        if len(cands) != 1:
            raise ValueError(f"{len(cands)} initial states match the scenario's constants; exactly one is required")
        return cands[0]

    def enabled(self, i: int, label: str) -> bool:
        return label in self.out.get(i, {})

    def step(self, i: int, label: str) -> int:
        return self.out[i][label]


def retry_same_enabled(s: Node, n: str, t: str, r: str, a: str, b: str) -> bool:
    return s.leader == n and r in s.issued and any(
        rec.request == r and rec.tenant == t and rec.approval == a and rec.binding == b and rec.epoch == s.epoch
        for rec in s.authorizations
    ) and a not in s.revokedApprovals


def retry_same_stale(s: Node, n: str, t: str, r: str, a: str, b: str) -> bool:
    """A recorded authorization exists for this retry, but the authority has moved on since it was issued (the model's RetrySame is
    disabled): the Core must refuse the retry."""
    return s.leader == n and r in s.issued and any(
        rec.request == r and rec.tenant == t and rec.approval == a and rec.binding == b and rec.epoch != s.epoch
        for rec in s.authorizations
    ) and a not in s.revokedApprovals


def reject_different_retry_enabled(s: Node, r: str, b: str) -> bool:
    return r in s.issued and any(rec.request == r and rec.binding != b for rec in s.authorizations)


def projection(s: Node) -> dict:
    return {
        "holder": s.leader,
        "epoch": s.epoch,
        "consumed": sorted(s.consumed),
        "issued": sorted(s.issued),
        # The policy revision and the signing key are part of what an authorization records (R-9): compared, not only counted.
        "authorizations": sorted([[r.request, r.tenant, r.approval, r.binding, r.policy, r.key] for r in s.authorizations]),
    }


def load(path: Path) -> dict:
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        return json.load(fh)


def build_graph(doc: dict) -> Graph:
    states = [parse_state(t) for t in doc["states"]]
    return Graph(states, [tuple(e) for e in doc["edges"]])
