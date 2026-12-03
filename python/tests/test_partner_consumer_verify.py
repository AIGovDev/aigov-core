"""Consumer-side verification as a separate process that sees only the supplier's public handoff.

The supplier side builds the artifacts (this test plays the supplier). The consumer runs partner/consumer_verify.py in a
subprocess that receives only the handoff directory: trust file, exchanged events, anchor values, fingerprint, and an
authorization. No supplier state directory or key file is passed to it.
"""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest
from _registry_world import World, settle_anchor
from test_cross_organization_key_trust import _authorization

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "partner" / "consumer_verify.py"
sys.path.insert(0, str(HERE / "partner"))
import consumer_verify as cv


@pytest.fixture()
def handoff(tmp_path: Path) -> dict:
    supplier = World(tmp_path / "supplier", registry_id="supplier-org")
    supplier.install_operator("supplier-key-admin")
    seed = supplier.register_active("supplier-exec-1", "supplier-key-admin")
    auth = _authorization(seed, "supplier-exec-1", datetime.now(UTC))
    settle_anchor(supplier)
    state = supplier.anchor.current()

    out = tmp_path / "handoff"
    out.mkdir()
    (out / "trust.json").write_text(
        json.dumps(supplier.trust_doc, indent=2), encoding="utf-8"
    )
    events = supplier.events()
    (out / "events.jsonl").write_text(
        "".join(json.dumps(e, sort_keys=True) + "\n" for e in events), encoding="utf-8"
    )
    (out / "authorization.json").write_text(
        json.dumps(auth, sort_keys=True), encoding="utf-8"
    )
    fingerprint = cv.trust_fingerprint(supplier.trust_doc)
    return {
        "dir": out,
        "fingerprint": fingerprint,
        "seq": state.seq,
        "head": state.head_hash,
    }


def _run(handoff: dict, consumer_dir: Path, **overrides) -> tuple[int, dict]:
    fields = {
        "trust": str(handoff["dir"] / "trust.json"),
        "expect_fingerprint": handoff["fingerprint"],
        "events": str(handoff["dir"] / "events.jsonl"),
        "anchor_seq": str(handoff["seq"]),
        "anchor_head": handoff["head"],
        "authorization": str(handoff["dir"] / "authorization.json"),
        "workdir": str(consumer_dir),
    }
    fields.update({k: str(v) for k, v in overrides.items()})
    consumer_dir.mkdir(parents=True, exist_ok=True)
    argv = [sys.executable, str(SCRIPT)]
    for key, value in fields.items():
        argv += [f"--{key.replace('_', '-')}", value]
    proc = subprocess.run(
        argv, capture_output=True, text=True, timeout=120, cwd=consumer_dir, check=False
    )
    assert proc.stdout.strip(), (
        f"consumer produced no verdict; exit={proc.returncode}; stderr={proc.stderr[-800:]}"
    )
    result = json.loads(proc.stdout.strip().splitlines()[-1])
    return proc.returncode, result


def test_the_second_organization_accepts_the_handoff_without_supplier_keys(
    handoff, tmp_path
):
    names = sorted(p.name for p in handoff["dir"].iterdir())
    assert names == ["authorization.json", "events.jsonl", "trust.json"], names
    for p in handoff["dir"].iterdir():
        assert b"seed" not in p.read_bytes().lower(), p.name
    code, result = _run(handoff, tmp_path / "consumer")
    assert code == 0, result
    assert result["verdict"] == "accepted" and result["authorization"] == "accepted", (
        result
    )


def test_a_wrong_out_of_band_fingerprint_is_refused_before_anything_is_imported(
    handoff, tmp_path
):
    wrong = ("0" if handoff["fingerprint"][0] != "0" else "1") + handoff["fingerprint"][
        1:
    ]
    code, result = _run(handoff, tmp_path / "consumer", expect_fingerprint=wrong)
    assert code == 2 and result["step"] == "trust_fingerprint", result
    assert not (tmp_path / "consumer" / "anchor.sqlite").exists()


def test_a_tampered_exchanged_event_is_refused(handoff, tmp_path):
    events = handoff["dir"] / "events.jsonl"
    text = events.read_text(encoding="utf-8")
    assert "supplier-exec-1" in text
    tampered = handoff["dir"] / "events-tampered.jsonl"
    tampered.write_text(
        text.replace("supplier-exec-1", "attacker-exec", 1), encoding="utf-8"
    )
    code, result = _run(handoff, tmp_path / "consumer", events=tampered)
    assert code == 1 and result["verdict"] == "refused", result


def test_a_rolled_back_anchor_is_refused_after_a_higher_anchor_was_recorded(
    handoff, tmp_path
):
    consumer = tmp_path / "consumer"
    code, result = _run(handoff, consumer)
    assert code == 0, result
    code, result = _run(handoff, consumer, anchor_seq=handoff["seq"] - 1)
    assert code == 1 and result["step"] == "anchor_rollback", result


def _anchored_handoff(tmp_path: Path) -> dict:
    """A supplier whose trust file (version 1) is anchored by a root-signed trust_anchor event. The handoff carries that file."""
    supplier = World(tmp_path / "supplier", registry_id="supplier-org")
    supplier.install_operator("supplier-key-admin")
    seed = supplier.register_active("supplier-exec-1", "supplier-key-admin")
    auth = _authorization(seed, "supplier-exec-1", datetime.now(UTC))
    trust_v1 = json.loads(json.dumps(supplier.trust_doc))
    trust_v1["trust_version"] = 1
    digest = cv.trust_fingerprint(trust_v1)
    supplier.reg.refresh()
    supplier.root_op("trust_anchor", trust_version=1, trust_digest=K_digest(trust_v1))
    row = supplier.anchor.current()
    assert row.trust_version == 1 and row.trust_digest == K_digest(trust_v1)
    out = tmp_path / "handoff"
    out.mkdir()
    (out / "trust.json").write_text(json.dumps(trust_v1, indent=2), encoding="utf-8")
    events = supplier.events()
    (out / "events.jsonl").write_text("".join(json.dumps(e, sort_keys=True) + "\n" for e in events), encoding="utf-8")
    (out / "authorization.json").write_text(json.dumps(auth, sort_keys=True), encoding="utf-8")
    return {"dir": out, "fingerprint": cv.trust_fingerprint(trust_v1), "seq": row.seq, "head": row.head_hash,
            "trust_version": row.trust_version, "trust_digest": row.trust_digest, "root_doc": supplier.trust_doc}


def K_digest(doc: dict) -> str:
    from aigov_py.trusted import keys as K

    return K.TrustConfig.from_dict(doc).digest


def _run_anchored(handoff: dict, consumer_dir: Path, **overrides) -> tuple[int, dict]:
    fields = {
        "trust": str(handoff["dir"] / "trust.json"),
        "expect_fingerprint": handoff["fingerprint"],
        "events": str(handoff["dir"] / "events.jsonl"),
        "anchor_seq": str(handoff["seq"]),
        "anchor_head": handoff["head"],
        "anchor_trust_version": str(handoff["trust_version"]),
        "anchor_trust_digest": handoff["trust_digest"],
        "authorization": str(handoff["dir"] / "authorization.json"),
        "workdir": str(consumer_dir),
    }
    fields.update({k: str(v) for k, v in overrides.items()})
    consumer_dir.mkdir(parents=True, exist_ok=True)
    argv = [sys.executable, str(SCRIPT)]
    for key, value in fields.items():
        argv += [f"--{key.replace('_', '-')}", value]
    proc = subprocess.run(argv, capture_output=True, text=True, timeout=120, cwd=consumer_dir, check=False)
    assert proc.stdout.strip(), f"consumer produced no verdict; exit={proc.returncode}; stderr={proc.stderr[-800:]}"
    return proc.returncode, json.loads(proc.stdout.strip().splitlines()[-1])


def test_an_anchored_trust_handoff_is_accepted_by_the_second_organization(tmp_path):
    handoff = _anchored_handoff(tmp_path)
    code, result = _run_anchored(handoff, tmp_path / "consumer")
    assert code == 0, result
    assert result["verdict"] == "accepted" and result["authorization"] == "accepted", result


def test_the_consumer_refuses_an_anchored_handoff_with_the_previous_trust_file(tmp_path):
    handoff = _anchored_handoff(tmp_path)
    old_path = handoff["dir"] / "trust-v0.json"
    old_path.write_text(json.dumps(handoff["root_doc"], indent=2), encoding="utf-8")
    old_fingerprint = cv.trust_fingerprint(handoff["root_doc"])
    code, result = _run_anchored(handoff, tmp_path / "consumer", trust=old_path, expect_fingerprint=old_fingerprint)
    assert code == 1 and result["verdict"] == "refused", result
