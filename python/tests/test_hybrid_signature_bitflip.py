"""Cryptographic regression tests: one flipped bit in an otherwise valid signature must be refused
by the cryptographic verification step itself (mirror of rust/tests/hybrid_signature_bitflip.rs).

The corrupted signature keeps its encoding and length, so schema and length checks pass. The assertion
is on the slot-specific message, which is raised only after the signature has been checked.
"""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")
from aigov_py.hybrid_export import public_keys, sign_hybrid_export, verify_hybrid_export

ROOT = Path(__file__).resolve().parents[2]
EXPORT = ROOT / "contracts/fixtures/interop/rust-signed-export-v3.json"
NOW = datetime(2030, 1, 1, tzinfo=UTC)


@pytest.fixture
def signed():
    ed = bytes(0x5A ^ i for i in range(32))
    ml = bytes(0xA5 ^ i for i in range(32))
    ed_pub, ml_pub = public_keys(ed, ml)
    trust = {
        "issuer_id": "bitflip-issuer",
        "ed25519_public_key_base64": ed_pub,
        "ml_dsa_65_public_key_base64": ml_pub,
        "active_from_utc": "2020-01-01T00:00:00Z",
        "active_until_utc": None,
        "revoked": False,
    }
    export = json.loads(EXPORT.read_text())
    record = sign_hybrid_export(
        export, trust, "signer", "2029-12-31T00:00:00Z", None, ed, ml, NOW
    )
    return export, trust, record


def _flip(encoded: str, byte: int, bit: int) -> str:
    raw = bytearray(base64.b64decode(encoded))
    raw[byte] ^= 1 << bit
    return base64.b64encode(bytes(raw)).decode("ascii")


def test_valid_signature_verifies_before_any_corruption(signed) -> None:
    export, trust, record = signed
    verify_hybrid_export(export, record, trust, NOW)


@pytest.mark.parametrize(
    ("byte", "bit"),
    [(0, 0), (0, 7), (31, 0), (31, 7), (32, 0), (32, 7), (63, 0), (63, 7)],
)
def test_flipped_bit_in_ed25519_signature_fails_at_ed25519_verification(
    signed, byte, bit
) -> None:
    export, trust, record = signed
    bad = dict(record)
    bad["ed25519_signature_base64"] = _flip(
        record["ed25519_signature_base64"], byte, bit
    )
    assert bad["ed25519_signature_base64"] != record["ed25519_signature_base64"]
    with pytest.raises(ValueError) as info:
        verify_hybrid_export(export, bad, trust, NOW)
    assert str(info.value) == "Ed25519 verification failed"


@pytest.mark.parametrize(
    ("byte", "bit"),
    [(0, 0), (0, 7), (1, 0), (1000, 3), (3308, 0), (3308, 7)],
)
def test_flipped_bit_in_ml_dsa_65_signature_fails_at_ml_dsa_verification(
    signed, byte, bit
) -> None:
    export, trust, record = signed
    bad = dict(record)
    bad["ml_dsa_65_signature_base64"] = _flip(
        record["ml_dsa_65_signature_base64"], byte, bit
    )
    assert bad["ml_dsa_65_signature_base64"] != record["ml_dsa_65_signature_base64"]
    with pytest.raises(ValueError) as info:
        verify_hybrid_export(export, bad, trust, NOW)
    assert str(info.value) == "ML-DSA-65 verification failed"
