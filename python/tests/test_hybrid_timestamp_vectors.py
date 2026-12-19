"""Timestamp canonicality for hybrid signatures: the shared vectors plus Rust/Python interop.

`contracts/fixtures/interop/hybrid-timestamp-vectors.json` is also checked by
`rust/tests/hybrid_timestamp_vectors.rs`. Both verifiers must accept exactly the same strings.
"""

from __future__ import annotations

import json
import os
import subprocess
from datetime import UTC, datetime
from pathlib import Path

import pytest

pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")
from aigov_py.hybrid_export import (
    _time,
    public_keys,
    sign_hybrid_export,
    verify_hybrid_export,
)

ROOT = Path(__file__).resolve().parents[2]
VECTORS = ROOT / "contracts/fixtures/interop/hybrid-timestamp-vectors.json"
EXPORT = ROOT / "contracts/fixtures/interop/rust-signed-export-v3.json"
NOW = datetime(2030, 1, 1, tzinfo=UTC)


def _setup():
    ed, ml = bytes(range(32)), bytes(reversed(range(32)))
    ed_pub, ml_pub = public_keys(ed, ml)
    trust = {
        "issuer_id": "test-issuer",
        "ed25519_public_key_base64": ed_pub,
        "ml_dsa_65_public_key_base64": ml_pub,
        "active_from_utc": "2020-01-01T00:00:00Z",
        "active_until_utc": None,
        "revoked": False,
    }
    return json.loads(EXPORT.read_text()), trust, ed, ml


def test_vectors_sign_or_refuse_as_specified() -> None:
    export, trust, ed, ml = _setup()
    fixture = json.loads(VECTORS.read_text(encoding="utf-8"))
    for case in fixture["cases"]:
        name, created, expect = case["name"], case["created_at_utc"], case["expect"]
        if expect == "accept":
            record = sign_hybrid_export(
                export, trust, "signer", created, None, ed, ml, NOW
            )
            verify_hybrid_export(export, record, trust, NOW)
        elif expect == "refuse":
            with pytest.raises(ValueError):
                sign_hybrid_export(export, trust, "signer", created, None, ed, ml, NOW)
        else:
            raise AssertionError(f"{name}: unknown expectation {expect}")


@pytest.mark.parametrize(
    "value",
    [
        "٢٠٢٩-12-31T00:00:00Z",  # Arabic-Indic digits
        "２０２９-12-31T00:00:00Z",  # fullwidth digits
        "2029-12-31T00:00:00٠Z",
    ],
)
def test_non_ascii_digits_are_rejected_by_the_timestamp_parser(value: str) -> None:
    with pytest.raises(ValueError):
        _time(value)


def test_canonical_timestamp_is_accepted_by_the_parser() -> None:
    assert _time("2029-12-31T00:00:00Z") == datetime(2029, 12, 31, tzinfo=UTC)


# The Rust CLI checks creation time against the real clock, so these must be in the past.
CANONICAL_PAST = [
    "2000-01-01T00:00:00Z",
    "2024-02-29T12:34:56Z",
    "2026-12-15T00:00:00Z",
]


def test_rust_signed_canonical_timestamps_verify_in_python(tmp_path: Path) -> None:
    binary = os.environ.get("AIGOV_HYBRID_RUST_BIN")
    if not binary:
        pytest.skip("set AIGOV_HYBRID_RUST_BIN to run Rust interoperability")
    ed, ml, trust = (tmp_path / n for n in ("ed.seed", "ml.seed", "trust.json"))
    subprocess.run(
        [binary, "keygen", "interop", "2000-01-01T00:00:00Z", ed, ml, trust], check=True
    )
    config = json.loads(trust.read_text())
    doc = json.loads(EXPORT.read_text())
    for created in CANONICAL_PAST:
        out = tmp_path / f"rust-{created.replace(':', '')}.json"
        subprocess.run(
            [binary, "sign", EXPORT, trust, "signer", created, "-", ed, ml, out],
            check=True,
        )
        verify_hybrid_export(
            doc, json.loads(out.read_text()), config, datetime.now(UTC)
        )
