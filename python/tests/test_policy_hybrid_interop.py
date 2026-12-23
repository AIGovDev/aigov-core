"""Hybrid-v1 policy bundles: Python and Rust verify each other's hybrid records.

Set AIGOV_CRYPTO_TRUST_RUST_BIN (crypto_trust_once) and AIGOV_POLICY_BUNDLE_RUST_BIN (policy_bundle_verify_once).
Without them the tests are skipped; CI builds both binaries.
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
from governance_fixture import POLICY_ISSUER, policy_document

from aigov_py import crypto_trust as ct
from aigov_py import policy_hybrid as ph

CT_BIN = os.environ.get("AIGOV_CRYPTO_TRUST_RUST_BIN")
POLICY_BIN = os.environ.get("AIGOV_POLICY_BUNDLE_RUST_BIN")
pytestmark = pytest.mark.skipif(
    not (CT_BIN and POLICY_BIN),
    reason="set AIGOV_CRYPTO_TRUST_RUST_BIN and AIGOV_POLICY_BUNDLE_RUST_BIN to run hybrid policy interoperability",
)
ED = bytes(range(32))
ML = bytes(reversed(range(32)))
CREATED = "2026-12-20T00:00:00Z"
NOW = datetime(2026, 12, 21, tzinfo=UTC)
NOW_TEXT = "2026-12-21T00:00:00Z"


def _trust_doc(purposes=("policy_bundle",), revoked_at=None, tenants=("*",)) -> dict:
    ed_pub, ml_pub = public_keys(ED, ML)
    return {
        "schema": ct.SCHEMA_TRUST_V3,
        "issuers": [
            {
                "issuer_id": POLICY_ISSUER,
                "keys": [
                    {
                        "profile": "hybrid-v1",
                        "ed25519_public_key_base64": ed_pub,
                        "ml_dsa_65_public_key_base64": ml_pub,
                        "purposes": list(purposes),
                        "tenants": list(tenants),
                        "active_from_utc": "2020-01-01T00:00:00Z",
                        "active_until_utc": None,
                        "revoked_at_utc": revoked_at,
                    }
                ],
            }
        ],
    }


def _bundle() -> dict:
    return json.loads(
        json.dumps(policy_document("1"))
    )  # the document as it would sit on disk


def _write(tmp: Path, name: str, doc) -> Path:
    path = tmp / name
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def _verify_rust(
    bundle_path: Path, trust_path: Path
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [POLICY_BIN, str(bundle_path), str(trust_path)],
        capture_output=True,
        text=True,
        check=False,
    )


def test_python_signed_hybrid_bundle_verifies_in_rust(tmp_path: Path) -> None:
    trust_doc = _trust_doc()
    trust = ct.load_trust(trust_doc)
    signed = ph.add_hybrid_record(
        _bundle(),
        trust=trust,
        ed25519_seed=ED,
        ml_dsa_65_seed=ML,
        signer="gov-ci",
        created_at_utc=CREATED,
        now=NOW,
    )
    assert ph.verify_hybrid_policy(signed, trust=trust, now=NOW) is ct.Reason.OK
    result = _verify_rust(
        _write(tmp_path, "bundle.json", signed),
        _write(tmp_path, "trust.json", trust_doc),
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "ok"


def test_rust_signed_hybrid_record_verifies_in_python(tmp_path: Path) -> None:
    trust_doc = _trust_doc()
    bundle = _bundle()
    payload = ph.payload_of(bundle)
    digest = ct.payload_digest(payload)
    request = {
        "purpose": "policy_bundle",
        "issuer_id": POLICY_ISSUER,
        "signer": "gov-ci",
        "created_at_utc": CREATED,
        "expires_at_utc": None,
        "payload": payload,
        "ed25519_seed_base64": base64.b64encode(ED).decode(),
        "ml_dsa_65_seed_base64": base64.b64encode(ML).decode(),
        "trust": trust_doc,
        "now": NOW_TEXT,
        "profile": "hybrid-v1",
        "policy_bundle_digest": digest,
    }
    req_path = _write(tmp_path, "sign-request.json", request)
    out = subprocess.run(
        [CT_BIN, "sign", str(req_path)], capture_output=True, text=True, check=False
    )
    assert out.returncode == 0, out.stderr
    envelope = json.loads(out.stdout)
    bundle["signatures"] = [
        {
            "kind": "hybrid-v1",
            "signer": "gov-ci",
            "created_at_utc": CREATED,
            "payload_digest_sha256": digest,
            "envelope": envelope,
        }
    ]
    trust = ct.load_trust(trust_doc)
    assert ph.verify_hybrid_policy(bundle, trust=trust, now=NOW) is ct.Reason.OK


def test_tampered_bundle_is_refused_by_rust(tmp_path: Path) -> None:
    trust_doc = _trust_doc()
    signed = ph.add_hybrid_record(
        _bundle(),
        trust=ct.load_trust(trust_doc),
        ed25519_seed=ED,
        ml_dsa_65_seed=ML,
        signer="gov-ci",
        created_at_utc=CREATED,
        now=NOW,
    )
    signed["policy_id"] = "tampered"
    result = _verify_rust(
        _write(tmp_path, "bundle.json", signed),
        _write(tmp_path, "trust.json", trust_doc),
    )
    assert result.returncode == 1
    assert "different bundle digest" in result.stderr


def test_classical_only_bundle_is_refused_by_both(tmp_path: Path) -> None:
    trust_doc = _trust_doc()
    bundle = _bundle()  # no hybrid record
    assert (
        ph.verify_hybrid_policy(bundle, trust=ct.load_trust(trust_doc), now=NOW)
        is ct.Reason.SIGNATURE_MISSING
    )
    result = _verify_rust(
        _write(tmp_path, "bundle.json", bundle),
        _write(tmp_path, "trust.json", trust_doc),
    )
    assert result.returncode == 1
    assert "no valid hybrid-v1 policy signature" in result.stderr


def test_revoked_signer_is_refused_by_both(tmp_path: Path) -> None:
    trust_doc = _trust_doc(revoked_at="2026-12-20T12:00:00Z")
    trust = ct.load_trust(trust_doc)
    signed = ph.add_hybrid_record(
        _bundle(),
        trust=ct.load_trust(_trust_doc()),
        ed25519_seed=ED,
        ml_dsa_65_seed=ML,
        signer="gov-ci",
        created_at_utc=CREATED,
        now=NOW,
    )
    assert (
        ph.verify_hybrid_policy(signed, trust=trust, now=NOW) is ct.Reason.KEY_REVOKED
    )
    result = _verify_rust(
        _write(tmp_path, "bundle.json", signed),
        _write(tmp_path, "trust.json", trust_doc),
    )
    assert result.returncode == 1
    assert "key_revoked" in result.stderr


def test_keys_from_a_migrated_legacy_trust_file_verify_in_rust(tmp_path: Path) -> None:
    from aigov_py.trust_migration import migrate_trust

    ed_pub, ml_pub = public_keys(ED, ML)
    legacy = [{"issuer_id": POLICY_ISSUER, "pubkeys_base64": [ed_pub]}]
    mapping = {
        POLICY_ISSUER: [
            {"ed25519_public_key_base64": ed_pub, "ml_dsa_65_public_key_base64": ml_pub}
        ]
    }
    migrated = migrate_trust(
        legacy,
        mapping,
        purposes=["policy_bundle"],
        tenants=["*"],
        active_from_utc="2020-01-01T00:00:00Z",
    )
    trust = ct.load_trust(migrated)
    signed = ph.add_hybrid_record(
        _bundle(),
        trust=trust,
        ed25519_seed=ED,
        ml_dsa_65_seed=ML,
        signer="gov-ci",
        created_at_utc=CREATED,
        now=NOW,
    )
    result = _verify_rust(
        _write(tmp_path, "bundle.json", signed),
        _write(tmp_path, "trust.json", migrated),
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "ok"


def test_cross_tenant_substitution_is_refused_by_both(tmp_path: Path) -> None:
    trust_doc = _trust_doc(tenants=("tenant-b",))
    trust = ct.load_trust(trust_doc)
    # A key bound to tenant-b cannot write a record for a bundle that selects tenant-a: the migration step refuses.
    bundle_a = _bundle()
    bundle_a["selectors"]["tenants"] = ["tenant-a"]
    with pytest.raises(ct.CryptoTrustError):
        ph.add_hybrid_record(
            bundle_a,
            trust=trust,
            ed25519_seed=ED,
            ml_dsa_65_seed=ML,
            signer="gov-ci",
            created_at_utc=CREATED,
            now=NOW,
        )
    # A record written for tenant-b, then the selectors changed to tenant-a: refused by both verifiers.
    bundle_b = _bundle()
    bundle_b["selectors"]["tenants"] = ["tenant-b"]
    signed_b = ph.add_hybrid_record(
        bundle_b,
        trust=trust,
        ed25519_seed=ED,
        ml_dsa_65_seed=ML,
        signer="gov-ci",
        created_at_utc=CREATED,
        now=NOW,
    )
    signed_b["selectors"]["tenants"] = ["tenant-a"]
    assert ph.verify_hybrid_policy(signed_b, trust=trust, now=NOW) is not ct.Reason.OK
    result = _verify_rust(
        _write(tmp_path, "bundle.json", signed_b),
        _write(tmp_path, "trust.json", trust_doc),
    )
    assert result.returncode == 1
    assert "different bundle digest" in result.stderr
