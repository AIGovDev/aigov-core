"""Generate the shared Phase 3 chain vectors (contracts/phase3/vectors.json).

Each case is a chain-level check: checkpoint links and ledger binding, anchors, state heads, snapshot chains and manifests.
Ledger contents are represented by the ledger's record hashes (the chain's own values), so the same case runs on the Rust
verifier (which reads a ledger file) and on the Python reference (which takes the hashes directly).

Keys are test keys derived from public labels. Expected verdicts are written by hand below; the generator runs the Python
reference on every case and stops if a verdict differs. ML-DSA-65 signing is randomized, so regeneration changes signature
bytes; the committed file is the authority and the tests check verdicts.
"""

from __future__ import annotations

import copy
import hashlib
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python"))

from aigov_py.crypto_trust import (
    load_trust,
    payload_digest,
    sign_envelope,
)
from aigov_py.hybrid_export import public_keys

from aigov_py import phase3_chain as ch

OUT = ROOT / "contracts" / "phase3" / "vectors.json"
SCHEMA = "aigov.phase3_chain_vectors.v1"


def utc(text: str) -> datetime:
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)


NOW = utc("2030-01-01T00:00:00Z")
KEY_TIME = NOW


def seeds(label: str) -> tuple[bytes, bytes]:
    return (
        hashlib.sha256(f"phase3-vectors/{label}/ed25519".encode()).digest(),
        hashlib.sha256(f"phase3-vectors/{label}/ml-dsa-65".encode()).digest(),
    )


def key_entry(
    label: str,
    purposes: list[str],
    revoked: str | None = None,
    active_from: str = "2020-01-01T00:00:00Z",
) -> dict:
    ed, ml = seeds(label)
    ed_pub, ml_pub = public_keys(ed, ml)
    return {
        "profile": "hybrid-v1",
        "ed25519_public_key_base64": ed_pub,
        "ml_dsa_65_public_key_base64": ml_pub,
        "purposes": purposes,
        "active_from_utc": active_from,
        "active_until_utc": None,
        "revoked_at_utc": revoked,
    }


def ops_trust(
    manifest_revoked: str | None = None, witness_revoked: str | None = None
) -> dict:
    return {
        "schema": "aigov.crypto_trust.v2",
        "issuers": [
            {
                "issuer_id": "ops",
                "keys": [
                    key_entry("operator", ["ledger_checkpoint"]),
                    key_entry(
                        "manifest-signer",
                        ["evidence_manifest"],
                        revoked=manifest_revoked,
                    ),
                ],
            },
            {
                "issuer_id": "witness",
                "keys": [
                    key_entry("witness", ["ledger_anchor"], revoked=witness_revoked)
                ],
            },
            {
                "issuer_id": "root",
                "keys": [key_entry("registry-admin", ["registry_snapshot"])],
            },
        ],
    }


def admin_trust() -> dict:
    return {
        "schema": "aigov.crypto_trust.v2",
        "issuers": [
            {
                "issuer_id": "root",
                "keys": [key_entry("registry-admin", ["registry_snapshot"])],
            }
        ],
    }


def registry(keys: list[dict]) -> dict:
    return {
        "schema": "aigov.crypto_trust.v2",
        "issuers": [{"issuer_id": "ops", "keys": keys}],
    }


def env(purpose: str, issuer: str, label: str, payload: dict, trust: dict) -> dict:
    ed, ml = seeds(label)
    return sign_envelope(
        purpose=purpose,
        issuer_id=issuer,
        signer=label,
        created_at_utc="2029-01-01T00:00:00Z",
        expires_at_utc=None,
        payload=payload,
        ed25519_seed=ed,
        ml_dsa_65_seed=ml,
        trust=load_trust(trust),
        now=utc("2029-01-01T00:00:00Z"),
    )


def record_hashes(n: int, tag: str) -> list[str]:
    return [hashlib.sha256(f"{tag}/{i}".encode()).hexdigest() for i in range(n)]


def checkpoint_payload(
    ledger: str, seq: int, prev: dict | None, count: int, hashes: list[str]
) -> dict:
    head = "GENESIS" if count == 0 else hashes[count - 1]
    return {
        "schema": ch.CHECKPOINT_SCHEMA,
        "ledger_id": ledger,
        "sequence": seq,
        "record_count": count,
        "chain_head": head,
        "previous_checkpoint_sha256": ch.NO_PREVIOUS
        if prev is None
        else payload_digest(prev),
    }


def checkpoints(
    ledger: str, hashes: list[str], counts: list[int], trust: dict
) -> list[dict]:
    out: list[dict] = []
    for seq, count in enumerate(counts):
        prev = out[-1]["payload"] if out else None
        p = checkpoint_payload(ledger, seq, prev, count, hashes)
        out.append(
            {
                "envelope": env("ledger_checkpoint", "ops", "operator", p, trust),
                "payload": p,
            }
        )
    return out


def anchors(cps: list[dict], trust: dict) -> list[dict]:
    out: list[dict] = []
    for seq, cp in enumerate(cps):
        prev = out[-1]["payload"] if out else None
        p = {
            "schema": ch.ANCHOR_SCHEMA,
            "ledger_id": cp["payload"]["ledger_id"],
            "anchor_sequence": seq,
            "anchored_checkpoint_sha256": payload_digest(cp["payload"]),
            "record_count": cp["payload"]["record_count"],
            "chain_head": cp["payload"]["chain_head"],
            "previous_anchor_sha256": ch.NO_PREVIOUS
            if prev is None
            else payload_digest(prev),
            "witness_id": "witness-1",
            "witnessed_at_utc": "2030-01-01T00:00:00Z",
        }
        out.append(
            {
                "envelope": env("ledger_anchor", "witness", "witness", p, trust),
                "payload": p,
            }
        )
    return out


def snapshots(n: int, reg: dict, trust: dict) -> list[dict]:
    out: list[dict] = []
    for seq in range(n):
        prev = out[-1]["payload"] if out else None
        p = {
            "schema": ch.SNAPSHOT_SCHEMA,
            "snapshot_sequence": seq,
            "previous_snapshot_sha256": ch.NO_PREVIOUS
            if prev is None
            else payload_digest(prev),
            "registry_sha256": ch.registry_digest(reg),
            "issuer_count": len(reg["issuers"]),
            "key_count": sum(len(i["keys"]) for i in reg["issuers"]),
        }
        out.append(
            {
                "envelope": env(
                    "registry_snapshot", "root", "registry-admin", p, trust
                ),
                "payload": p,
                "registry": reg,
            }
        )
    return out


def state_heads(
    ledger: str,
    hashes: list[str],
    snaps_all: list[dict],
    points: list[tuple[int, int]],
    trust: dict,
) -> list[dict]:
    out: list[dict] = []
    for seq, (count, snap_count) in enumerate(points):
        prev = out[-1]["payload"] if out else None
        snaps = snaps_all[:snap_count]
        p = {
            "schema": ch.STATE_HEAD_SCHEMA,
            "state_sequence": seq,
            "previous_state_head_sha256": ch.NO_PREVIOUS
            if prev is None
            else payload_digest(prev),
            "ledger_id": ledger,
            "ledger_record_count": count,
            "ledger_chain_head": "GENESIS" if count == 0 else hashes[count - 1],
            "snapshot_count": snap_count,
            "snapshot_head_sha256": ch.NO_PREVIOUS
            if not snaps
            else payload_digest(snaps[-1]["payload"]),
            "witness_id": "witness-1",
            "witnessed_at_utc": "2030-01-01T00:00:00Z",
        }
        out.append(
            {
                "envelope": env("ledger_anchor", "witness", "witness", p, trust),
                "payload": p,
            }
        )
    return out


def evidence_manifest(
    cps: list[dict],
    snaps: list[dict],
    items: dict[str, bytes],
    trust: dict,
    policy: list[dict],
) -> dict:
    p = {
        "schema": ch.MANIFEST_SCHEMA,
        "manifest_id": "manifest-1",
        "evidence": [
            {"name": n, "sha256": hashlib.sha256(b).hexdigest()}
            for n, b in items.items()
        ],
        "policy_revisions": policy,
        "checkpoint": {
            "ledger_id": cps[0]["payload"]["ledger_id"],
            "sequence": cps[0]["payload"]["sequence"],
            "checkpoint_sha256": payload_digest(cps[0]["payload"]),
        },
        "trust_state": {
            "snapshot_count": len(snaps),
            "snapshot_head_sha256": ch.NO_PREVIOUS
            if not snaps
            else payload_digest(snaps[-1]["payload"]),
        },
    }
    return {
        "envelope": env("evidence_manifest", "ops", "manifest-signer", p, trust),
        "payload": p,
    }


def case(name: str, kind: str, inputs: dict, expect: str | dict) -> dict:
    return {"name": name, "kind": kind, "input": inputs, "expect": expect}


def build_cases() -> list[dict]:
    cases: list[dict] = []
    ops = ops_trust()
    admin = admin_trust()
    ledger = "ledger-main"
    hashes = record_hashes(6, "main")
    reg = registry([key_entry("operator", ["ledger_checkpoint"])])
    snaps = snapshots(3, reg, admin)
    cps = checkpoints(ledger, hashes, [2, 4, 6], ops)
    anc = anchors(cps, ops)
    evid = {"report.json": b'{"decision":"approved"}', "card.md": b"# card"}
    policy = [{"policy_id": "gov-main", "revision": 7, "digest_sha256": "a" * 64}]
    man = evidence_manifest(cps[:1], snaps[:1], evid, ops, policy)
    sh = state_heads(ledger, hashes, snaps, [(4, 2), (6, 3)], ops)
    base = {"now": "2030-01-01T00:00:00Z", "key_time": "2030-01-01T00:00:00Z"}

    cases.append(
        case(
            "checkpoint_links_ok",
            "checkpoint_links",
            {**base, "trust": ops, "checkpoints": cps},
            "ok",
        )
    )
    cases.append(
        case(
            "checkpoint_ledger_ok",
            "checkpoint_chain",
            {"checkpoints": cps, "record_hashes": hashes, **base, "trust": ops},
            "ok",
        )
    )
    cases.append(
        case(
            "checkpoint_ledger_truncated",
            "checkpoint_chain",
            {"checkpoints": cps, "record_hashes": hashes[:3], **base, "trust": ops},
            {"refuse_contains": "truncation or rollback"},
        )
    )
    # The first checkpoint commits to record 2 (index 1); rewriting that record must be refused.
    rewritten = hashes[:1] + ["f" * 64] + hashes[2:]
    cases.append(
        case(
            "checkpoint_ledger_rewritten",
            "checkpoint_chain",
            {"checkpoints": cps, "record_hashes": rewritten, **base, "trust": ops},
            {"refuse_contains": "rewrite"},
        )
    )
    cases.append(
        case(
            "checkpoint_replayed",
            "checkpoint_links",
            {**base, "trust": ops, "checkpoints": [cps[0], cps[0]]},
            {"refuse_contains": "sequence"},
        )
    )
    cases.append(
        case(
            "checkpoint_wrong_purpose",
            "checkpoint_links",
            {
                **base,
                "trust": ops,
                "checkpoints": [
                    {
                        "envelope": {**cps[0]["envelope"], "purpose": "policy_bundle"},
                        "payload": cps[0]["payload"],
                    }
                ],
            },
            {"refuse_contains": "purpose"},
        )
    )
    late = ops_trust()
    late["issuers"][0]["keys"][0]["active_from_utc"] = "2031-01-01T00:00:00Z"
    cases.append(
        case(
            "checkpoint_key_not_yet_active",
            "checkpoint_links",
            {
                "now": base["now"],
                "key_time": base["key_time"],
                "trust": late,
                "checkpoints": cps,
            },
            {"refuse_contains": "key_not_yet_active"},
        )
    )
    cases.append(
        case(
            "anchor_chain_ok",
            "anchor_chain",
            {
                "anchors": anc,
                "checkpoints": cps,
                "record_hashes": hashes,
                **base,
                "trust": ops,
            },
            "ok",
        )
    )
    cases.append(
        case(
            "anchor_simultaneous_rollback",
            "anchor_chain",
            {
                "anchors": anc,
                "checkpoints": checkpoints(ledger, hashes[:3], [3], ops),
                "record_hashes": hashes[:3],
                **base,
                "trust": ops,
            },
            {"refuse_contains": "anchored checkpoint is missing"},
        )
    )
    cases.append(
        case(
            "anchor_truncation",
            "anchor_chain",
            {
                "anchors": anc,
                "checkpoints": cps,
                "record_hashes": hashes[:3],
                **base,
                "trust": ops,
            },
            {"refuse_contains": "truncation or rollback"},
        )
    )
    cases.append(
        case(
            "state_heads_ok",
            "state_heads",
            {
                "heads": sh,
                "record_hashes": hashes,
                "snapshots": snaps,
                **base,
                "trust": ops,
            },
            "ok",
        )
    )
    cases.append(
        case(
            "state_heads_simultaneous_rollback",
            "state_heads",
            {
                "heads": sh,
                "record_hashes": hashes[:3],
                "snapshots": snaps[:1],
                **base,
                "trust": ops,
            },
            {"refuse_contains": "rollback of the ledger"},
        )
    )
    cases.append(
        case(
            "state_heads_registry_rollback",
            "state_heads",
            {
                "heads": sh,
                "record_hashes": hashes,
                "snapshots": snaps[:2],
                **base,
                "trust": ops,
            },
            {"refuse_contains": "rollback of the registry"},
        )
    )
    cases.append(
        case(
            "snapshot_chain_ok",
            "snapshot_chain",
            {"snapshots": snaps, **base, "trust": admin},
            "ok",
        )
    )
    tampered = copy.deepcopy(snaps)
    tampered[1]["registry"]["issuers"][0]["keys"].append(
        key_entry("extra", ["audit_export"])
    )
    cases.append(
        case(
            "snapshot_registry_altered",
            "snapshot_chain",
            {"snapshots": tampered, **base, "trust": admin},
            {"refuse_contains": "does not match its committed digest"},
        )
    )
    removed = registry([key_entry("other", ["ledger_checkpoint"])])
    removed_snaps = [snaps[0], snapshots(2, removed, admin)[1]]
    removed_snaps[1]["payload"]["previous_snapshot_sha256"] = payload_digest(
        snaps[0]["payload"]
    )
    removed_snaps[1]["envelope"] = env(
        "registry_snapshot",
        "root",
        "registry-admin",
        removed_snaps[1]["payload"],
        admin,
    )
    removed_snaps[1]["payload"]["registry_sha256"] = ch.registry_digest(removed)
    removed_snaps[1]["envelope"] = env(
        "registry_snapshot",
        "root",
        "registry-admin",
        removed_snaps[1]["payload"],
        admin,
    )
    removed_snaps[1]["registry"] = removed
    cases.append(
        case(
            "snapshot_key_removed",
            "snapshot_chain",
            {"snapshots": removed_snaps, **base, "trust": admin},
            {"refuse_contains": "removed from the registry history"},
        )
    )
    cases.append(
        case(
            "manifest_ok",
            "manifest",
            {
                "manifest": man,
                "evidence": {k: v.hex() for k, v in evid.items()},
                "checkpoints": cps,
                "snapshots": snaps,
                **base,
                "trust": ops,
            },
            "ok",
        )
    )
    # Historical verification: the manifest key is revoked on 2029-06-01. Judged at 2029-03-01 it is accepted; judged now it is refused.
    revoked_ops = ops_trust(manifest_revoked="2029-06-01T00:00:00Z")
    hist_base = {
        "checkpoints": cps,
        "snapshots": snaps[:1],
        "trust": revoked_ops,
        "evidence": {k: v.hex() for k, v in evid.items()},
        "manifest": man,
    }
    cases.append(
        case(
            "manifest_historical_at_key_time_ok",
            "manifest",
            {**hist_base, "now": base["now"], "key_time": "2029-03-01T00:00:00Z"},
            "ok",
        )
    )
    cases.append(
        case(
            "manifest_historical_judged_now_refused",
            "manifest",
            {**hist_base, "now": base["now"], "key_time": base["key_time"]},
            {"refuse_contains": "key_revoked"},
        )
    )
    cases.append(
        case(
            "manifest_altered_evidence",
            "manifest",
            {
                "manifest": man,
                "evidence": {
                    "report.json": b'{"decision":"denied"}'.hex(),
                    "card.md": b"# card".hex(),
                },
                "checkpoints": cps,
                "snapshots": snaps,
                **base,
                "trust": ops,
            },
            {"refuse_contains": "altered"},
        )
    )
    cases.append(
        case(
            "manifest_missing_evidence",
            "manifest",
            {
                "manifest": man,
                "evidence": {"report.json": evid["report.json"].hex()},
                "checkpoints": cps,
                "snapshots": snaps,
                **base,
                "trust": ops,
            },
            {"refuse_contains": "differs from the manifest"},
        )
    )
    cases.append(
        case(
            "manifest_registry_rollback",
            "manifest",
            {
                "manifest": evidence_manifest(cps[:1], snaps, evid, ops, policy),
                "evidence": {k: v.hex() for k, v in evid.items()},
                "checkpoints": cps,
                "snapshots": snaps[:0],
                **base,
                "trust": ops,
            },
            {"refuse_contains": "rollback of the registry"},
        )
    )
    tampered_man = copy.deepcopy(man)
    tampered_man["payload"]["policy_revisions"][0]["revision"] = 6
    cases.append(
        case(
            "manifest_tampered_policy",
            "manifest",
            {
                "manifest": tampered_man,
                "evidence": {k: v.hex() for k, v in evid.items()},
                "checkpoints": cps,
                "snapshots": snaps,
                **base,
                "trust": ops,
            },
            {"refuse_contains": "payload_digest_mismatch"},
        )
    )
    return cases


def check_with_reference(c: dict) -> None:
    """Run the Python reference on the case and compare with the hand-written expectation."""
    i = c["input"]
    # Each case carries its own verification time and key time; the reference must use them, not a fixed value.
    now = utc(i.get("now", "2030-01-01T00:00:00Z"))
    kt = utc(i.get("key_time", "2030-01-01T00:00:00Z"))
    got: str
    try:
        if c["kind"] == "checkpoint_links":
            ch.verify_checkpoint_links(
                i["checkpoints"], load_trust(i["trust"]), now, kt
            )
        elif c["kind"] == "checkpoint_chain":
            ch.verify_checkpoint_chain(
                i["checkpoints"], i["record_hashes"], load_trust(i["trust"]), now, kt
            )
        elif c["kind"] == "anchor_chain":
            ch.verify_anchor_chain(
                i["anchors"],
                i["checkpoints"],
                i["record_hashes"],
                load_trust(i["trust"]),
                load_trust(i["trust"]),
                now,
                kt,
            )
        elif c["kind"] == "state_heads":
            ch.verify_state_heads(
                i["heads"],
                i["record_hashes"],
                i["snapshots"],
                load_trust(i["trust"]),
                load_trust(i["trust"]),
                now,
                kt,
            )
        elif c["kind"] == "snapshot_chain":
            ch.verify_snapshot_chain(i["snapshots"], load_trust(i["trust"]), now, kt)
        elif c["kind"] == "manifest":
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
        got = "ok"
    except ch.Phase3Refused as exc:
        got = f"refused: {exc}"
    expect = c["expect"]
    if expect == "ok":
        if got != "ok":
            raise SystemExit(f"{c['name']}: expected ok, reference said {got}")
    else:
        needle = expect["refuse_contains"]
        if not got.startswith("refused") or needle not in got:
            raise SystemExit(
                f"{c['name']}: expected refusal containing {needle!r}, reference said {got}"
            )


def canonical_probes(cps: list[dict]) -> list[dict]:
    """Payloads whose canonical SHA-256 both implementations must reproduce (the other side recomputes each digest)."""
    literal = {
        "b": {"z": [1, -2, 3], "a": "řeka ☃"},
        "a": 'x"y\\z',
        "n": 9223372036854775807,
    }
    return [
        {
            "name": "checkpoint_payload",
            "payload": cps[0]["payload"],
            "sha256": payload_digest(cps[0]["payload"]),
        },
        {
            "name": "unicode_and_nesting",
            "payload": literal,
            "sha256": payload_digest(literal),
        },
        {"name": "empty_object", "payload": {}, "sha256": payload_digest({})},
    ]


def serialise(cases: list[dict], probes: list[dict]) -> dict:
    def enc(v):
        if isinstance(v, bytes):
            return v.hex()
        if isinstance(v, dict):
            return {k: enc(x) for k, x in v.items()}
        if isinstance(v, list):
            return [enc(x) for x in v]
        return v

    return {
        "schema": SCHEMA,
        "generator": "python",
        "cases": [enc(c) for c in cases],
        "canonical_probes": probes,
    }


def build_checkpoints_for_probes() -> list[dict]:
    ops = ops_trust()
    hashes = record_hashes(6, "main")
    return checkpoints("ledger-main", hashes, [2, 4, 6], ops)


def main() -> None:
    cases = build_cases()
    for c in cases:
        check_with_reference(c)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(
        json.dumps(
            serialise(cases, canonical_probes(build_checkpoints_for_probes())),
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    print(
        f"wrote {len(cases)} cases to {OUT.relative_to(ROOT)}; the reference agrees with every expectation"
    )


if __name__ == "__main__":
    main()
