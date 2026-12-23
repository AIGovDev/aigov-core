"""Shared Phase 3 chain vectors, checked by the Python reference (contracts/phase3/vectors.json).

The Rust suite (rust/tests/phase3_vectors.rs) reads the same file and must reach the same verdict for every case.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from aigov_py.crypto_trust import load_trust

from aigov_py import phase3_chain as ch

ROOT = Path(__file__).resolve().parents[2]
VECTORS = json.loads(
    (ROOT / "contracts" / "phase3" / "vectors.json").read_text(encoding="utf-8")
)
RUST_VECTORS = json.loads(
    (ROOT / "contracts" / "phase3" / "rust_vectors.json").read_text(encoding="utf-8")
)
ALL_CASES = [
    (name, c)
    for name, doc in (("python", VECTORS), ("rust", RUST_VECTORS))
    for c in doc["cases"]
]


def _utc(text: str) -> datetime:
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)


def _run(case: dict) -> str:
    i = case["input"]
    now = _utc(i["now"]) if "now" in i else None
    kt = _utc(i["key_time"]) if "key_time" in i else None
    try:
        kind = case["kind"]
        if kind == "checkpoint_links":
            ch.verify_checkpoint_links(
                i["checkpoints"], load_trust(i["trust"]), now, kt
            )
        elif kind == "checkpoint_chain":
            ch.verify_checkpoint_chain(
                i["checkpoints"], i["record_hashes"], load_trust(i["trust"]), now, kt
            )
        elif kind == "anchor_chain":
            ch.verify_anchor_chain(
                i["anchors"],
                i["checkpoints"],
                i["record_hashes"],
                load_trust(i["trust"]),
                load_trust(i["trust"]),
                now,
                kt,
            )
        elif kind == "state_heads":
            ch.verify_state_heads(
                i["heads"],
                i["record_hashes"],
                i["snapshots"],
                load_trust(i["trust"]),
                load_trust(i["trust"]),
                now,
                kt,
            )
        elif kind == "snapshot_chain":
            ch.verify_snapshot_chain(i["snapshots"], load_trust(i["trust"]), now, kt)
        elif kind == "manifest":
            ev = {k: bytes.fromhex(v) for k, v in i["evidence"].items()}
            ch.verify_manifest(
                i["manifest"],
                ev,
                i["checkpoints"],
                i["snapshots"],
                load_trust(i["trust"]),
                load_trust(i["trust"]),
                now,
                kt,
            )
        else:
            raise AssertionError(f"unknown kind {kind}")
    except ch.Phase3Refused as exc:
        return f"refused: {exc}"
    return "ok"


@pytest.mark.parametrize(
    "generator,case", ALL_CASES, ids=lambda x: x if isinstance(x, str) else x["name"]
)
def test_reference_agrees_with_the_shared_vector(generator: str, case: dict) -> None:
    """Both directions: the Python reference checks Python-generated and Rust-generated artifacts alike."""
    got = _run(case)
    expect = case["expect"]
    if expect == "ok":
        assert got == "ok", got
    else:
        assert got.startswith("refused"), got
        assert expect["refuse_contains"] in got, got


@pytest.mark.parametrize("doc_name,doc", [("python", VECTORS), ("rust", RUST_VECTORS)])
def test_canonical_probes_match_the_reference(doc_name: str, doc: dict) -> None:
    """Canonical equivalence: the reference reproduces the recorded SHA-256 of every probe payload, from either generator."""
    assert doc["canonical_probes"], f"{doc_name} vectors carry no canonical probes"
    for probe in doc["canonical_probes"]:
        assert ch.payload_digest(probe["payload"]) == probe["sha256"], probe["name"]


def test_rust_vectors_cover_substitution_stripping_and_downgrade() -> None:
    names = {c["name"] for c in RUST_VECTORS["cases"]}
    assert {
        "rust_checkpoint_other_ledger_substituted",
        "rust_checkpoint_signature_stripped",
        "rust_checkpoint_profile_downgraded",
    } <= names


def test_vectors_cover_every_kind_and_both_outcomes() -> None:
    kinds = {c["kind"] for c in VECTORS["cases"]}
    assert kinds == {
        "checkpoint_links",
        "checkpoint_chain",
        "anchor_chain",
        "state_heads",
        "snapshot_chain",
        "manifest",
    }
    accepted = [c for c in VECTORS["cases"] if c["expect"] == "ok"]
    refused = [c for c in VECTORS["cases"] if c["expect"] != "ok"]
    assert len(accepted) >= 4 and len(refused) >= 15


def _mutate(value):
    """A different value of the same JSON type."""
    if isinstance(value, bool):
        return not value
    if isinstance(value, int):
        return value + 1
    if isinstance(value, str):
        return value + "x"
    if value is None:
        return "x"
    return "mutated"


def _artifact_payloads(case: dict):
    """(label, index-or-None, the payload field-holder) for the artifact that each accepted case verifies."""
    i = case["input"]
    kind = case["kind"]
    if kind == "checkpoint_links":
        return [("checkpoints", 0, i["checkpoints"])]
    if kind == "checkpoint_chain":
        return [("checkpoints", 0, i["checkpoints"])]
    if kind == "anchor_chain":
        return [("anchors", 0, i["anchors"])]
    if kind == "state_heads":
        return [("heads", 0, i["heads"])]
    if kind == "snapshot_chain":
        return [("snapshots", 0, i["snapshots"])]
    if kind == "manifest":
        return [("manifest", None, i["manifest"])]
    return []


@pytest.mark.parametrize(
    "generator,case",
    [(g, c) for g, c in ALL_CASES if c["expect"] == "ok"],
    ids=lambda x: x if isinstance(x, str) else x["name"],
)
def test_every_single_payload_field_mutation_of_an_accepted_case_is_refused(
    generator: str,
    case: dict,
) -> None:
    """Adversarial: change one top-level payload field of the first artifact at a time. Every mutation must be refused."""
    import copy

    survivors = []
    for label, _index, holder in _artifact_payloads(case):
        # A manifest is one object; every other artifact is the first element of a list.
        base_payload = (
            holder["payload"] if label == "manifest" else holder[0]["payload"]
        )
        for field in list(base_payload):
            mutated = copy.deepcopy(case)
            target = (
                mutated["input"]["manifest"]
                if label == "manifest"
                else mutated["input"][label][0]
            )
            target["payload"][field] = _mutate(base_payload[field])
            if _run(mutated) == "ok":
                survivors.append(f"{label}.{field}")
    assert not survivors, f"mutations accepted: {survivors}"
