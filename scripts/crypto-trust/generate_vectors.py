"""Generate contracts/crypto-trust/vectors.json: the shared test vectors of the Cryptographic Trust Layer.

The expected verdict of every negative case is written here by hand. The reference verifier is run on each case
only to confirm the expectation; if it disagrees, generation stops and nothing is written. Key material is derived
from fixed public test seeds (SHA-256 of a label). These are test keys and must never be used outside tests.

Regeneration is not byte-reproducible: ML-DSA-65 signing is randomized, so each run changes the signature bytes (Ed25519
is deterministic). Everything else is identical between runs. The committed contracts/crypto-trust/vectors.json is
therefore the authority; the tests check its verdicts, not its signature bytes. Regenerate only when the cases change.

Run from the repository root with the locked Python environment:
    python/.venv/bin/python scripts/crypto-trust/generate_vectors.py
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python"))

from aigov_py.canonical_json import canonical_bytes
from aigov_py.hybrid_export import ed25519_sign, ml_dsa_65_sign, public_keys

from aigov_py import crypto_trust as ct

OUT = ROOT / "contracts/crypto-trust/vectors.json"
NOW_TEXT = "2030-01-01T00:00:00Z"
NOW = datetime(2030, 1, 1, tzinfo=UTC)
CREATED = "2029-12-31T00:00:00Z"
PAYLOAD = {"name": "vector", "count": 3, "items": ["a", "b"]}
BUNDLE_DIGEST = hashlib.sha256(b"policy bundle used by the vectors").hexdigest()


def seed(label: str) -> bytes:
    return hashlib.sha256(f"aigov crypto-trust test seed: {label}".encode()).digest()


def key(label: str, purposes: list[str], **window) -> tuple[dict, bytes, bytes]:
    ed, ml = seed(label + "/ed25519"), seed(label + "/ml-dsa-65")
    ed_pub, ml_pub = public_keys(ed, ml)
    record = {
        "profile": "hybrid-v1",
        "ed25519_public_key_base64": ed_pub,
        "ml_dsa_65_public_key_base64": ml_pub,
        "purposes": purposes,
        "active_from_utc": window.get("active_from", "2020-01-01T00:00:00Z"),
        "active_until_utc": window.get("active_until"),
        "revoked_at_utc": window.get("revoked_at"),
    }
    return record, ed, ml


K1, K1_ED, K1_ML = key(
    "iss-a/k1", ["policy_bundle", "audit_export", "hybrid_audit_export"]
)
K2, K2_ED, K2_ML = key("iss-a/k2", ["ledger_checkpoint"])
K3, K3_ED, K3_ML = key(
    "iss-a/revoked", ["policy_bundle"], revoked_at="2029-06-01T00:00:00Z"
)
K4, K4_ED, K4_ML = key(
    "iss-a/not-yet", ["policy_bundle"], active_from="2031-01-01T00:00:00Z"
)
K5, K5_ED, K5_ML = key(
    "iss-a/expired", ["policy_bundle"], active_until="2029-01-01T00:00:00Z"
)
K6, K6_ED, K6_ML = key("iss-a/k6", ["evidence_manifest", "execution_authorization"])
KB, KB_ED, KB_ML = key("iss-b/k1", ["policy_bundle"])
K7, K7_ED, K7_ML = key(
    "iss-a/late", ["policy_bundle"], active_from="2029-06-01T00:00:00Z"
)

TRUST = {
    "schema": ct.SCHEMA_TRUST,
    "issuers": [
        {"issuer_id": "iss-a", "keys": [K1, K2, K3, K4, K5, K6, K7]},
        {"issuer_id": "iss-b", "keys": [KB]},
    ],
}
TRUST_STORE = ct.load_trust(TRUST)


def sign_raw(envelope: dict, ed: bytes, ml: bytes, domain: str | None = None) -> dict:
    """Sign an envelope WITHOUT the signer's trust checks. Used only to build negative vectors on purpose."""
    body = {k: v for k, v in envelope.items() if k != "signatures"}
    if domain is not None:
        body["domain"] = domain
    message = body["domain"].encode("utf-8") + canonical_bytes(body)
    out = dict(envelope)
    out["signatures"] = {
        "ed25519": base64.b64encode(ed25519_sign(ed, message)).decode("ascii"),
        "ml_dsa_65": base64.b64encode(ml_dsa_65_sign(ml, message)).decode("ascii"),
    }
    return out


def make(
    purpose: str,
    issuer: str,
    kid_key: tuple,
    *,
    created=CREATED,
    expires=None,
    bundle=BUNDLE_DIGEST,
    payload=PAYLOAD,
) -> dict:
    record, ed, ml = kid_key
    ed_pub, ml_pub = (
        base64.b64decode(record["ed25519_public_key_base64"]),
        base64.b64decode(record["ml_dsa_65_public_key_base64"]),
    )
    envelope = {
        "schema": ct.SCHEMA_ENVELOPE,
        "profile": "hybrid-v1",
        "purpose": purpose,
        "domain": ct.REGISTRY["purposes"][purpose],
        "issuer_id": issuer,
        "signer": "vector-signer",
        "created_at_utc": created,
        "expires_at_utc": expires,
        "policy_bundle_digest_sha256": bundle if purpose == "policy_bundle" else None,
        "payload_digest_sha256": ct.payload_digest(payload),
        "kid_ed25519": ct._kid(ed_pub),
        "kid_ml_dsa_65": ct._kid(ml_pub),
    }
    return sign_raw(envelope, ed, ml)


def case(
    name: str,
    envelope,
    expect: str,
    *,
    payload=PAYLOAD,
    bundle=BUNDLE_DIGEST,
    allowed=("hybrid-v1",),
    note: str = "",
    key_time: str | None = None,
) -> dict:
    # key_time "now": the key window is evaluated at the verification time (runtime mode), not at created_at_utc.
    return {
        "name": name,
        "envelope": envelope,
        "payload": payload,
        "policy_bundle_digest": bundle,
        "allowed_profiles": list(allowed),
        "expect": expect,
        "note": note,
        "key_time": key_time,
    }


def flip_bit(encoded: str, byte: int, bit: int = 0) -> str:
    raw = bytearray(base64.b64decode(encoded))
    raw[byte] ^= 1 << bit
    return base64.b64encode(bytes(raw)).decode("ascii")


def build_cases() -> list[dict]:
    cases: list[dict] = []
    # Positive: every purpose, issuers, and the fixed bundle digest.
    cases.append(
        case(
            "ok_policy_bundle",
            make("policy_bundle", "iss-a", (K1, K1_ED, K1_ML)),
            "ok",
            note="policy bundle, bound digest",
        )
    )
    cases.append(
        case("ok_audit_export", make("audit_export", "iss-a", (K1, K1_ED, K1_ML)), "ok")
    )
    cases.append(
        case(
            "ok_hybrid_audit_export",
            make("hybrid_audit_export", "iss-a", (K1, K1_ED, K1_ML)),
            "ok",
        )
    )
    cases.append(
        case(
            "ok_ledger_checkpoint",
            make("ledger_checkpoint", "iss-a", (K2, K2_ED, K2_ML)),
            "ok",
        )
    )
    cases.append(
        case(
            "ok_evidence_manifest",
            make("evidence_manifest", "iss-a", (K6, K6_ED, K6_ML)),
            "ok",
        )
    )
    cases.append(
        case(
            "ok_execution_authorization",
            make(
                "execution_authorization",
                "iss-a",
                (K6, K6_ED, K6_ML),
                expires="2030-06-01T00:00:00Z",
            ),
            "ok",
            note="with expiry in the future",
        )
    )
    cases.append(
        case(
            "ok_second_issuer", make("policy_bundle", "iss-b", (KB, KB_ED, KB_ML)), "ok"
        )
    )

    good = make("policy_bundle", "iss-a", (K1, K1_ED, K1_ML))
    # Profile and purpose
    cases.append(
        case(
            "unknown_profile",
            {**good, "profile": "classical-v1"},
            "unknown_profile",
            note="no classical-only profile exists",
        )
    )
    cases.append(case("profile_not_allowed", good, "profile_not_allowed", allowed=()))
    cases.append(
        case(
            "unknown_purpose",
            make("policy_bundle", "iss-a", (K1, K1_ED, K1_ML))
            | {"purpose": "casual", "domain": "casual\x00"},
            "unknown_purpose",
        )
    )
    cases.append(
        case(
            "domain_mismatch",
            {**good, "domain": ct.REGISTRY["purposes"]["audit_export"]},
            "domain_mismatch",
            note="domain of another purpose",
        )
    )
    # Signatures
    wrong_domain = make("policy_bundle", "iss-a", (K1, K1_ED, K1_ML))
    cases.append(
        case(
            "signed_under_other_domain",
            sign_raw(
                wrong_domain,
                K1_ED,
                K1_ML,
                domain=ct.REGISTRY["purposes"]["audit_export"],
            ),
            "ed25519_invalid",
            note="a valid signature for another domain",
        )
    )
    missing_ml = copy.deepcopy(good)
    del missing_ml["signatures"]["ml_dsa_65"]
    cases.append(
        case(
            "ml_signature_missing",
            missing_ml,
            "signature_missing",
            note="classical-only envelope refused",
        )
    )
    missing_ed = copy.deepcopy(good)
    del missing_ed["signatures"]["ed25519"]
    cases.append(case("ed25519_signature_missing", missing_ed, "signature_missing"))
    bad_ed = copy.deepcopy(good)
    bad_ed["signatures"]["ed25519"] = flip_bit(good["signatures"]["ed25519"], 40)
    cases.append(case("ed25519_bit_flipped", bad_ed, "ed25519_invalid"))
    bad_ml = copy.deepcopy(good)
    bad_ml["signatures"]["ml_dsa_65"] = flip_bit(
        good["signatures"]["ml_dsa_65"], 1000, 3
    )
    cases.append(case("ml_dsa_65_bit_flipped", bad_ml, "ml_dsa_65_invalid"))
    swapped = copy.deepcopy(good)
    swapped["signatures"]["ed25519"], swapped["signatures"]["ml_dsa_65"] = (
        good["signatures"]["ml_dsa_65"],
        good["signatures"]["ed25519"],
    )
    cases.append(
        case(
            "signatures_swapped",
            swapped,
            "ed25519_invalid",
            note="wrong lengths fail in their own slot",
        )
    )
    noncanon = copy.deepcopy(good)
    # Same length and alphabet, but the padding-adjacent character carries non-zero unused bits (non-canonical).
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    sig = good["signatures"]["ed25519"]
    idx = alphabet.index(sig[-3])
    noncanon["signatures"]["ed25519"] = sig[:-3] + alphabet[idx ^ 1] + sig[-2:]
    cases.append(case("ed25519_noncanonical_base64", noncanon, "ed25519_invalid"))
    # Runtime mode: the creation time is signer-supplied. Validity is judged at the verifier's clock.
    cases.append(
        case(
            "runtime_key_late_activation_ok",
            make(
                "policy_bundle",
                "iss-a",
                (K7, K7_ED, K7_ML),
                created="2029-03-01T00:00:00Z",
            ),
            "ok",
            key_time="now",
            note="signer claims a time before the key was active; the key is active now",
        )
    )
    cases.append(
        case(
            "runtime_key_revoked_after_creation",
            make(
                "policy_bundle",
                "iss-a",
                (K3, K3_ED, K3_ML),
                created="2029-03-01T00:00:00Z",
            ),
            "key_revoked",
            key_time="now",
            note="created before revocation but judged now: revoked",
        )
    )
    # Issuers, keys, purposes
    cases.append(
        case(
            "unknown_issuer",
            make("policy_bundle", "nobody", (K1, K1_ED, K1_ML)),
            "unknown_issuer",
        )
    )
    kid_mix = copy.deepcopy(good)
    kid_mix["kid_ml_dsa_65"] = ct._kid(
        base64.b64decode(KB["ml_dsa_65_public_key_base64"])
    )
    cases.append(case("kid_from_another_key", kid_mix, "kid_mismatch"))
    cases.append(
        case(
            "no_key_for_purpose",
            make("audit_export", "iss-a", (K2, K2_ED, K2_ML)),
            "no_key_for_purpose",
            note="ledger-only key used for an audit export",
        )
    )
    cases.append(
        case(
            "key_not_yet_active",
            make("policy_bundle", "iss-a", (K4, K4_ED, K4_ML)),
            "key_not_yet_active",
        )
    )
    cases.append(
        case(
            "key_expired",
            make("policy_bundle", "iss-a", (K5, K5_ED, K5_ML)),
            "key_expired",
        )
    )
    cases.append(
        case(
            "key_revoked",
            make("policy_bundle", "iss-a", (K3, K3_ED, K3_ML)),
            "key_revoked",
            note="created after the revocation time",
        )
    )
    cases.append(
        case(
            "created_before_key_active",
            make(
                "policy_bundle",
                "iss-a",
                (K7, K7_ED, K7_ML),
                created="2029-03-01T00:00:00Z",
            ),
            "key_not_yet_active",
            note="verified later, but the key was not active when created",
        )
    )
    # Historical evidence: created while K3 was valid, verified after its revocation: still valid.
    cases.append(
        case(
            "ok_created_before_revocation",
            make(
                "policy_bundle",
                "iss-a",
                (K3, K3_ED, K3_ML),
                created="2029-03-01T00:00:00Z",
            ),
            "ok",
            note="revocation applies to envelopes created at or after it",
        )
    )
    # Ed25519 malleability: S' = S + L (the group order) is a valid-looking non-canonical signature.
    ed_order = 2**252 + 27742317777372353535851937790883648493
    malleable = copy.deepcopy(good)
    raw = bytearray(base64.b64decode(good["signatures"]["ed25519"]))
    s_value = int.from_bytes(raw[32:], "little")
    malleable_s = (s_value + ed_order).to_bytes(32, "little")
    raw[32:] = malleable_s
    malleable["signatures"]["ed25519"] = base64.b64encode(bytes(raw)).decode("ascii")
    cases.append(
        case(
            "ed25519_malleable_s_plus_l",
            malleable,
            "ed25519_invalid",
            note="non-canonical S is refused by strict verification",
        )
    )
    # Key substitution: this key's identifiers, another key's signatures.
    other = sign_raw(make("policy_bundle", "iss-a", (K1, K1_ED, K1_ML)), K6_ED, K6_ML)
    cases.append(
        case(
            "signed_by_other_key",
            other,
            "ed25519_invalid",
            note="kids of K1, signatures of K6",
        )
    )
    # Canonical JSON: control characters and non-ASCII must serialize identically in both languages.
    tricky = {"s": 'a\u0001\u00e9\u007f"\\', "n": None, "b": True}
    cases.append(
        case(
            "ok_payload_control_and_unicode",
            make("policy_bundle", "iss-a", (K1, K1_ED, K1_ML), payload=tricky),
            "ok",
            payload=tricky,
        )
    )
    extra_slot = copy.deepcopy(good)
    extra_slot["signatures"]["ed25519_backup"] = good["signatures"]["ed25519"]
    cases.append(
        case(
            "extra_signature_slot",
            extra_slot,
            "malformed",
            note="a slot the profile does not define",
        )
    )
    # Time
    cases.append(
        case(
            "created_in_the_future",
            make(
                "policy_bundle",
                "iss-a",
                (K1, K1_ED, K1_ML),
                created="2031-01-01T00:00:00Z",
            ),
            "not_yet_valid",
        )
    )
    cases.append(
        case(
            "signature_expired",
            make(
                "policy_bundle",
                "iss-a",
                (K1, K1_ED, K1_ML),
                expires="2029-12-31T12:00:00Z",
            ),
            "signature_expired",
        )
    )
    cases.append(
        case(
            "expires_not_after_created",
            make(
                "policy_bundle",
                "iss-a",
                (K1, K1_ED, K1_ML),
                expires="2029-12-30T00:00:00Z",
            ),
            "malformed",
        )
    )
    # Binding
    cases.append(
        case(
            "payload_changed",
            good,
            "payload_digest_mismatch",
            payload={**PAYLOAD, "count": 4},
        )
    )
    cases.append(
        case("bundle_digest_changed", good, "policy_digest_mismatch", bundle="b" * 64)
    )
    no_bundle = make("policy_bundle", "iss-a", (K1, K1_ED, K1_ML))
    no_bundle["policy_bundle_digest_sha256"] = None
    cases.append(case("policy_bundle_without_bundle_digest", no_bundle, "malformed"))
    # Canonical forms and structure
    for name, value in [
        ("created_with_offset", "2029-12-31T00:00:00+00:00"),
        ("created_with_fraction", "2029-12-31T00:00:00.000Z"),
        ("created_lowercase_z", "2029-12-31T00:00:00z"),
        ("created_with_space", " 2029-12-31T00:00:00Z"),
        ("created_leap_second", "2029-12-31T23:59:60Z"),
        ("created_arabic_digits", "٢٠٢٩-12-31T00:00:00Z"),
        ("created_fullwidth_digits", "２０２９-12-31T00:00:00Z"),
    ]:
        cases.append(
            case(
                name,
                make("policy_bundle", "iss-a", (K1, K1_ED, K1_ML), created=value),
                "malformed",
            )
        )
    unknown = copy.deepcopy(good)
    unknown["note"] = "not part of the format"
    cases.append(case("unknown_field", unknown, "malformed"))
    wrong_schema = copy.deepcopy(good)
    wrong_schema["schema"] = "aigov.signed.v1"
    cases.append(case("wrong_schema", wrong_schema, "malformed"))
    short_digest = copy.deepcopy(good)
    short_digest["payload_digest_sha256"] = "ABC"
    cases.append(case("digest_not_lowercase_hex", short_digest, "malformed"))
    # The envelope is signed over PAYLOAD; the verifier is given the unsupported payload and must refuse it as malformed.
    cases.append(
        case(
            "payload_out_of_range_integer",
            make("policy_bundle", "iss-a", (K1, K1_ED, K1_ML)),
            "malformed",
            payload={"v": 2**64},
        )
    )
    cases.append(
        case(
            "payload_float",
            make("policy_bundle", "iss-a", (K1, K1_ED, K1_ML)),
            "malformed",
            payload={"v": 1.5},
        )
    )
    return cases


def main() -> int:
    cases = build_cases()
    for c in cases:
        verdict = ct.verify_envelope(
            c["envelope"],
            payload=c["payload"],
            trust=TRUST_STORE,
            now=NOW,
            allowed_profiles=c["allowed_profiles"],
            policy_bundle_digest=c["policy_bundle_digest"],
            key_time=NOW if c.get("key_time") == "now" else None,
        )
        if verdict.reason.value != c["expect"]:
            print(
                f"ABORT: {c['name']}: expected {c['expect']}, reference verifier returned {verdict.reason.value}",
                file=sys.stderr,
            )
            return 1
    document = {
        "schema": "aigov.crypto_trust_vectors.v1",
        "description": (
            "Shared vectors for the Cryptographic Trust Layer. Each case is verified with the given trust file, "
            "verification time, allowed profiles and policy bundle digest. Expected verdicts are hand-written in "
            "scripts/crypto-trust/generate_vectors.py and checked against the reference verifier at generation time. "
            "Test keys are derived from public labels; they are not secrets. ML-DSA-65 signatures are randomized, so "
            "regenerating changes signature bytes only; the committed file is authoritative."
        ),
        "now": NOW_TEXT,
        "trust": TRUST,
        "cases": cases,
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(
        json.dumps(document, indent=2, ensure_ascii=True) + "\n", encoding="utf-8"
    )
    print(f"wrote {len(cases)} cases to {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
