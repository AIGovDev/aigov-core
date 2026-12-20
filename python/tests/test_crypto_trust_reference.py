"""Regression tests for the Cryptographic Trust Layer reference implementation (aigov_py.crypto_trust).

Each test names the invariant it protects. Shared vectors are checked here and in the Rust suite (PR 1.2).
"""

from __future__ import annotations

import base64
import copy
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest
from aigov_py.hybrid_export import public_keys

from aigov_py import crypto_trust as ct

ROOT = Path(__file__).resolve().parents[2]
VECTORS = json.loads(
    (ROOT / "contracts/crypto-trust/vectors.json").read_text(encoding="utf-8")
)
REGISTRY_JSON = json.loads(
    (ROOT / "contracts/crypto-trust/registry.json").read_text(encoding="utf-8")
)
NOW = datetime(2030, 1, 1, tzinfo=UTC)
TRUST = ct.load_trust(VECTORS["trust"])


def _verify(case: dict):
    return ct.verify_envelope(
        case["envelope"],
        payload=case["payload"],
        trust=TRUST,
        now=NOW,
        allowed_profiles=case["allowed_profiles"],
        policy_bundle_digest=case["policy_bundle_digest"],
        key_time=NOW if case.get("key_time") == "now" else None,
    )


# I-registry: the embedded registry equals the shared contract.
def test_embedded_registry_matches_contract() -> None:
    contract_purposes = {
        name: entry["domain"] for name, entry in REGISTRY_JSON["purposes"].items()
    }
    assert contract_purposes == ct.REGISTRY["purposes"]
    for name, profile in REGISTRY_JSON["profiles"].items():
        embedded = ct.REGISTRY["profiles"][name]
        assert tuple(profile["signatures"]) == embedded["signatures"]
        assert profile["public_key_bytes"] == embedded["public_key_bytes"]
        assert profile["signature_bytes"] == embedded["signature_bytes"]
    assert set(REGISTRY_JSON["profiles"]) == set(ct.REGISTRY["profiles"])


# Shared vectors: every case returns the expected verdict from the reference verifier.
@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda c: c["name"])
def test_shared_vector(case: dict) -> None:
    assert _verify(case).reason.value == case["expect"]


def test_vectors_contain_each_refusal_reason() -> None:
    expected = {c["expect"] for c in VECTORS["cases"]}
    refusals = {r.value for r in ct.Reason} - {"ok"}
    assert refusals - expected == set(), (
        f"no vector exercises: {sorted(refusals - expected)}"
    )


# I-profile: unknown or disallowed profiles are refused before any signature is checked.
def test_unknown_profile_refused_and_not_silently_downgraded() -> None:
    case = next(c for c in VECTORS["cases"] if c["name"] == "ok_policy_bundle")
    env = copy.deepcopy(case["envelope"])
    env["profile"] = "ed25519-only"
    verdict = ct.verify_envelope(
        env,
        payload=case["payload"],
        trust=TRUST,
        now=NOW,
        policy_bundle_digest=case["policy_bundle_digest"],
    )
    assert verdict.reason is ct.Reason.UNKNOWN_PROFILE


def test_trust_file_refuses_unknown_profile_and_purpose() -> None:
    doc = copy.deepcopy(VECTORS["trust"])
    doc["issuers"][0]["keys"][0]["profile"] = "classical-v1"
    with pytest.raises(ct.CryptoTrustError) as exc:
        ct.load_trust(doc)
    assert exc.value.reason is ct.Reason.UNKNOWN_PROFILE

    doc = copy.deepcopy(VECTORS["trust"])
    doc["issuers"][0]["keys"][0]["purposes"] = ["policy_bundle", "casual"]
    with pytest.raises(ct.CryptoTrustError) as exc:
        ct.load_trust(doc)
    assert exc.value.reason is ct.Reason.UNKNOWN_PURPOSE


# I-strict: unknown fields are refused in envelopes and trust files, never ignored.
def test_trust_file_refuses_unknown_field() -> None:
    doc = copy.deepcopy(VECTORS["trust"])
    doc["issuers"][0]["keys"][0]["fallback_profile"] = "classical-v1"
    with pytest.raises(ct.CryptoTrustError) as exc:
        ct.load_trust(doc)
    assert exc.value.reason is ct.Reason.MALFORMED


# I-single-signature: a valid Ed25519 signature alone never verifies a hybrid envelope.
def test_ed25519_alone_is_refused() -> None:
    case = next(c for c in VECTORS["cases"] if c["name"] == "ok_policy_bundle")
    env = copy.deepcopy(case["envelope"])
    del env["signatures"]["ml_dsa_65"]
    verdict = ct.verify_envelope(
        env,
        payload=case["payload"],
        trust=TRUST,
        now=NOW,
        policy_bundle_digest=case["policy_bundle_digest"],
    )
    assert verdict.reason is ct.Reason.SIGNATURE_MISSING


# I-domain: a signature made under another purpose's domain does not verify.
def test_cross_purpose_signature_is_refused() -> None:
    case = next(c for c in VECTORS["cases"] if c["name"] == "signed_under_other_domain")
    assert _verify(case).reason is ct.Reason.ED25519_INVALID


def test_hybrid_audit_export_domain_is_not_reused_for_policy_bundle() -> None:
    # A genuine hybrid-audit-export signature, relabelled as a policy bundle with the domain rewritten, must fail
    # because the signature covers the old domain. The bundle digest is set so that the signature check is reached.
    ok_case = next(c for c in VECTORS["cases"] if c["name"] == "ok_hybrid_audit_export")
    bundle_case = next(c for c in VECTORS["cases"] if c["name"] == "ok_policy_bundle")
    env = copy.deepcopy(ok_case["envelope"])
    env["purpose"] = "policy_bundle"
    env["domain"] = ct.REGISTRY["purposes"]["policy_bundle"]
    env["policy_bundle_digest_sha256"] = bundle_case["policy_bundle_digest"]
    verdict = ct.verify_envelope(
        env,
        payload=ok_case["payload"],
        trust=TRUST,
        now=NOW,
        policy_bundle_digest=bundle_case["policy_bundle_digest"],
    )
    assert verdict.reason is ct.Reason.ED25519_INVALID


# I-scope: a key is refused for purposes outside its scope, both when verifying and when signing.
def test_signing_refuses_out_of_scope_key() -> None:
    ed, ml = bytes(range(32)), bytes(reversed(range(32)))
    ed_pub, ml_pub = public_keys(ed, ml)
    trust = ct.load_trust(
        {
            "schema": ct.SCHEMA_TRUST,
            "issuers": [
                {
                    "issuer_id": "scope-test",
                    "keys": [
                        {
                            "profile": "hybrid-v1",
                            "ed25519_public_key_base64": ed_pub,
                            "ml_dsa_65_public_key_base64": ml_pub,
                            "purposes": ["ledger_checkpoint"],
                            "active_from_utc": "2020-01-01T00:00:00Z",
                            "active_until_utc": None,
                            "revoked_at_utc": None,
                        }
                    ],
                }
            ],
        }
    )
    with pytest.raises(ct.CryptoTrustError) as exc:
        ct.sign_envelope(
            purpose="policy_bundle",
            issuer_id="scope-test",
            signer="test",
            created_at_utc="2029-12-31T00:00:00Z",
            expires_at_utc=None,
            payload={"x": 1},
            ed25519_seed=ed,
            ml_dsa_65_seed=ml,
            trust=trust,
            now=NOW,
            policy_bundle_digest="a" * 64,
        )
    assert exc.value.reason is ct.Reason.NO_KEY_FOR_PURPOSE


def test_signing_refuses_unknown_issuer_key_pair() -> None:
    with pytest.raises(ct.CryptoTrustError) as exc:
        ct.sign_envelope(
            purpose="policy_bundle",
            issuer_id="iss-a",
            signer="test",
            created_at_utc="2029-12-31T00:00:00Z",
            expires_at_utc=None,
            payload={"x": 1},
            ed25519_seed=bytes(range(32)),
            ml_dsa_65_seed=bytes(range(32)),
            trust=TRUST,
            now=NOW,
            policy_bundle_digest="a" * 64,
        )
    assert exc.value.reason is ct.Reason.NO_KEY_FOR_PURPOSE


# I-binding: the bundle digest and the payload are both bound; changing either is refused.
def test_payload_and_bundle_are_bound() -> None:
    case = next(c for c in VECTORS["cases"] if c["name"] == "ok_policy_bundle")
    assert (
        _verify({**case, "payload": {**case["payload"], "count": 99}}).reason
        is ct.Reason.PAYLOAD_DIGEST_MISMATCH
    )
    assert (
        _verify({**case, "policy_bundle_digest": "c" * 64}).reason
        is ct.Reason.POLICY_DIGEST_MISMATCH
    )


# I-roundtrip: an envelope produced by the signer verifies, and a tampered copy does not.
def test_sign_then_verify_round_trip() -> None:
    ed, ml = bytes(range(32)), bytes(reversed(range(32)))
    ed_pub, ml_pub = public_keys(ed, ml)
    trust = ct.load_trust(
        {
            "schema": ct.SCHEMA_TRUST,
            "issuers": [
                {
                    "issuer_id": "rt",
                    "keys": [
                        {
                            "profile": "hybrid-v1",
                            "ed25519_public_key_base64": ed_pub,
                            "ml_dsa_65_public_key_base64": ml_pub,
                            "purposes": ["policy_bundle"],
                            "active_from_utc": "2020-01-01T00:00:00Z",
                            "active_until_utc": None,
                            "revoked_at_utc": None,
                        }
                    ],
                }
            ],
        }
    )
    payload = {"policy": "p", "limit": 3}
    bundle = "d" * 64
    env = ct.sign_envelope(
        purpose="policy_bundle",
        issuer_id="rt",
        signer="test",
        created_at_utc="2029-12-31T00:00:00Z",
        expires_at_utc=None,
        payload=payload,
        ed25519_seed=ed,
        ml_dsa_65_seed=ml,
        trust=trust,
        now=NOW,
        policy_bundle_digest=bundle,
    )
    assert ct.verify_envelope(
        env, payload=payload, trust=trust, now=NOW, policy_bundle_digest=bundle
    ).ok
    tampered = copy.deepcopy(env)
    tampered["signer"] = "someone-else"
    assert (
        ct.verify_envelope(
            tampered, payload=payload, trust=trust, now=NOW, policy_bundle_digest=bundle
        ).reason
        is ct.Reason.ED25519_INVALID
    )


# I-identity: two keys of one issuer may not share a component key (ambiguous identity is refused at load).
def test_duplicate_component_key_in_issuer_is_refused() -> None:
    doc = copy.deepcopy(VECTORS["trust"])
    issuer = doc["issuers"][0]
    second = copy.deepcopy(issuer["keys"][1])
    second["ed25519_public_key_base64"] = issuer["keys"][0]["ed25519_public_key_base64"]
    issuer["keys"].append(second)
    with pytest.raises(ct.CryptoTrustError) as exc:
        ct.load_trust(doc)
    assert exc.value.reason is ct.Reason.MALFORMED


# I-strict: the signer label is printable ASCII, 1 to 256 characters.
def test_signer_label_is_validated() -> None:
    case = next(c for c in VECTORS["cases"] if c["name"] == "ok_policy_bundle")
    for bad in ["", "tab\there", "x" * 257, "\u00e9t\u00e9"]:
        env = copy.deepcopy(case["envelope"])
        env["signer"] = bad
        assert _verify({**case, "envelope": env}).reason is ct.Reason.MALFORMED, bad


# I-time: expiry at or before creation is malformed, not a silently expired signature.
def test_expiry_before_creation_is_malformed() -> None:
    case = next(c for c in VECTORS["cases"] if c["name"] == "expires_not_after_created")
    assert _verify(case).reason is ct.Reason.MALFORMED


# I-numbers: payloads follow the export number rules.
def test_payload_numbers_follow_export_rules() -> None:
    with pytest.raises(ValueError):
        ct.payload_digest({"v": 1.5})
    with pytest.raises(ValueError):
        ct.payload_digest({"v": 2**64})
    assert len(ct.payload_digest({"v": 2**64 - 1})) == 64


# Interoperability with the hybrid primitive module: the shared key derivation is the same.
def test_primitives_are_the_hybrid_export_primitives() -> None:
    from aigov_py import hybrid_export

    assert ct.public_keys is hybrid_export.public_keys
    assert ct.ed25519_sign is hybrid_export.ed25519_sign
    assert ct.ed25519_verify is hybrid_export.ed25519_verify
    assert ct.ml_dsa_65_sign is hybrid_export.ml_dsa_65_sign
    assert ct.ml_dsa_65_verify is hybrid_export.ml_dsa_65_verify


def test_base64_is_canonical() -> None:
    case = next(
        c for c in VECTORS["cases"] if c["name"] == "ed25519_noncanonical_base64"
    )
    raw = base64.b64decode(case["envelope"]["signatures"]["ed25519"])
    assert len(raw) == 64
    assert _verify(case).reason is ct.Reason.ED25519_INVALID


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
