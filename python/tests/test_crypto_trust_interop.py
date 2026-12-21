"""Bidirectional interoperability of the Cryptographic Trust Layer: Python and Rust.

Set AIGOV_CRYPTO_TRUST_RUST_BIN to the built `crypto_trust_once` binary (cargo build --locked --bin crypto_trust_once).
Without it the tests are skipped, as the existing Rust interoperability tests are.
"""

from __future__ import annotations

import base64
import json
import os
import subprocess
from datetime import UTC, datetime
from pathlib import Path

import pytest
from aigov_py.hybrid_export import public_keys

from aigov_py import crypto_trust as ct

ROOT = Path(__file__).resolve().parents[2]
VECTORS = json.loads(
    (ROOT / "contracts/crypto-trust/vectors.json").read_text(encoding="utf-8")
)
RUST_BIN = os.environ.get("AIGOV_CRYPTO_TRUST_RUST_BIN")
pytestmark = pytest.mark.skipif(
    not RUST_BIN, reason="set AIGOV_CRYPTO_TRUST_RUST_BIN to run Rust interoperability"
)
NOW_TEXT = VECTORS["now"]
NOW = datetime(2030, 1, 1, tzinfo=UTC)


def _rust(mode: str, request: dict, tmp_path: Path) -> subprocess.CompletedProcess[str]:
    path = tmp_path / f"{mode}-request.json"
    path.write_text(json.dumps(request), encoding="utf-8")
    return subprocess.run(
        [RUST_BIN, mode, str(path)], capture_output=True, text=True, check=False
    )


@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda c: c["name"])
def test_rust_verdict_matches_shared_vector(case: dict, tmp_path: Path) -> None:
    result = _rust(
        "verify",
        {
            "envelope": case["envelope"],
            "payload": case["payload"],
            "trust": VECTORS["trust"],
            "now": NOW_TEXT,
            "allowed_profiles": case["allowed_profiles"],
            "policy_bundle_digest": case["policy_bundle_digest"],
            "key_time": NOW_TEXT if case.get("key_time") == "now" else None,
        },
        tmp_path,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == case["expect"]


def test_python_signature_verifies_in_rust(tmp_path: Path) -> None:
    case = next(c for c in VECTORS["cases"] if c["name"] == "ok_policy_bundle")
    assert ct.verify_envelope(
        case["envelope"],
        payload=case["payload"],
        trust=ct.load_trust(VECTORS["trust"]),
        now=NOW,
        policy_bundle_digest=case["policy_bundle_digest"],
    ).ok
    result = _rust(
        "verify",
        {
            "envelope": case["envelope"],
            "payload": case["payload"],
            "trust": VECTORS["trust"],
            "now": NOW_TEXT,
            "allowed_profiles": ["hybrid-v1"],
            "policy_bundle_digest": case["policy_bundle_digest"],
        },
        tmp_path,
    )
    assert result.stdout.strip() == "ok", result.stderr


def _seeds() -> tuple[bytes, bytes]:
    return bytes(range(32)), bytes(reversed(range(32)))


def _single_key_trust(purposes: list[str]) -> dict:
    ed, ml = _seeds()
    ed_pub, ml_pub = public_keys(ed, ml)
    return {
        "schema": ct.SCHEMA_TRUST,
        "issuers": [
            {
                "issuer_id": "interop",
                "keys": [
                    {
                        "profile": "hybrid-v1",
                        "ed25519_public_key_base64": ed_pub,
                        "ml_dsa_65_public_key_base64": ml_pub,
                        "purposes": purposes,
                        "active_from_utc": "2020-01-01T00:00:00Z",
                        "active_until_utc": None,
                        "revoked_at_utc": None,
                    }
                ],
            }
        ],
    }


BUNDLE = "e" * 64


def test_rust_signature_verifies_in_python(tmp_path: Path) -> None:
    ed, ml = _seeds()
    trust_doc = _single_key_trust(["policy_bundle"])
    payload = {"policy": "rust-made", "limit": 7}
    result = _rust(
        "sign",
        {
            "purpose": "policy_bundle",
            "issuer_id": "interop",
            "signer": "rust",
            "created_at_utc": "2029-12-31T00:00:00Z",
            "expires_at_utc": None,
            "payload": payload,
            "ed25519_seed_base64": base64.b64encode(ed).decode(),
            "ml_dsa_65_seed_base64": base64.b64encode(ml).decode(),
            "trust": trust_doc,
            "now": NOW_TEXT,
            "profile": "hybrid-v1",
            "policy_bundle_digest": BUNDLE,
        },
        tmp_path,
    )
    assert result.returncode == 0, result.stderr
    envelope = json.loads(result.stdout)
    verdict = ct.verify_envelope(
        envelope,
        payload=payload,
        trust=ct.load_trust(trust_doc),
        now=NOW,
        policy_bundle_digest=BUNDLE,
    )
    assert verdict.reason is ct.Reason.OK


def test_rust_refuses_to_sign_out_of_scope(tmp_path: Path) -> None:
    ed, ml = _seeds()
    result = _rust(
        "sign",
        {
            "purpose": "policy_bundle",
            "issuer_id": "interop",
            "signer": "rust",
            "created_at_utc": "2029-12-31T00:00:00Z",
            "expires_at_utc": None,
            "payload": {"x": 1},
            "ed25519_seed_base64": base64.b64encode(ed).decode(),
            "ml_dsa_65_seed_base64": base64.b64encode(ml).decode(),
            "trust": _single_key_trust(["ledger_checkpoint"]),
            "now": NOW_TEXT,
            "profile": "hybrid-v1",
            "policy_bundle_digest": BUNDLE,
        },
        tmp_path,
    )
    assert result.returncode == 1
    assert result.stderr.strip() == "no_key_for_purpose"
