"""Cryptographic Trust Layer: reference implementation (Python).

Canonical, versioned, domain-separated signature envelopes with purpose-scoped keys. The layer reuses the
Ed25519 and ML-DSA-65 operations in `aigov_py.hybrid_export` and contains no cryptographic code of its own.

Format and rules: docs/security/CRYPTO_TRUST_FORMAT.md. Registry: contracts/crypto-trust/registry.json.
Shared vectors: contracts/crypto-trust/vectors.json (checked by the Python and Rust test suites).

Verification never raises for a verdict. It returns a Verdict whose `reason` is the first failing check, in the
fixed order documented in the format document. A verdict is `Reason.OK` only when every required signature verified.
"""

from __future__ import annotations

import base64
import hashlib
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from typing import Any

from aigov_py.audit_export_signing import _reject_unsupported_numbers
from aigov_py.canonical_json import canonical_bytes
from aigov_py.hybrid_export import (
    ed25519_sign,
    ed25519_verify,
    ml_dsa_65_sign,
    ml_dsa_65_verify,
    public_keys,
)

SCHEMA_ENVELOPE = "aigov.signed.v2"
SCHEMA_TRUST = "aigov.crypto_trust.v2"
# Tenant-scoped registry: every key names the tenants it may sign for. v2 carries no tenant binding.
SCHEMA_TRUST_V3 = "aigov.crypto_trust.v3"

# Embedded copy of contracts/crypto-trust/registry.json. tests/test_crypto_trust_reference.py fails if they differ.
REGISTRY: dict[str, Any] = {
    "profiles": {
        "hybrid-v1": {
            "signatures": ("ed25519", "ml_dsa_65"),
            "public_key_bytes": {"ed25519": 32, "ml_dsa_65": 1952},
            "signature_bytes": {"ed25519": 64, "ml_dsa_65": 3309},
        },
    },
    "purposes": {
        "policy_bundle": "aigov.policy_bundle.v4\x00",
        "audit_export": "aigov.audit_export.v4\x00",
        "hybrid_audit_export": "AIGOV-HYBRID-AUDIT-EXPORT-V1\x00",
        "ledger_checkpoint": "aigov.ledger_checkpoint.v1\x00",
        "evidence_manifest": "aigov.evidence_manifest.v1\x00",
        "execution_authorization": "aigov.execution_authorization.v2\x00",
        "ledger_anchor": "aigov.ledger_anchor.v1\x00",
        "registry_snapshot": "aigov.registry_snapshot.v1\x00",
        "human_approval": "aigov.human_approval.v1\x00",
        "authorization_revocation": "aigov.authorization_revocation.v1\x00",
        "approval_revocation": "aigov.approval_revocation.v1\x00",
        "trust_manifest": "aigov.trust_manifest.v1\x00",
    },
}

ENVELOPE_FIELDS = frozenset(
    {
        "schema",
        "profile",
        "purpose",
        "domain",
        "issuer_id",
        "signer",
        "created_at_utc",
        "expires_at_utc",
        "policy_bundle_digest_sha256",
        "payload_digest_sha256",
        "kid_ed25519",
        "kid_ml_dsa_65",
        "signatures",
    }
)
TRUST_KEY_FIELDS = frozenset(
    {
        "profile",
        "ed25519_public_key_base64",
        "ml_dsa_65_public_key_base64",
        "purposes",
        "active_from_utc",
        "active_until_utc",
        "revoked_at_utc",
    }
)
TRUST_KEY_FIELDS_V3 = TRUST_KEY_FIELDS | {"tenants"}
TRUST_FILE_FIELDS = frozenset({"schema", "issuers"})
TRUST_ISSUER_FIELDS = frozenset({"issuer_id", "keys"})

_TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_LABEL = re.compile(r"[!-~]{1,256}")
DEFAULT_ALLOWED_PROFILES = ("hybrid-v1",)


class Reason(str, Enum):
    OK = "ok"
    MALFORMED = "malformed"
    UNKNOWN_PROFILE = "unknown_profile"
    PROFILE_NOT_ALLOWED = "profile_not_allowed"
    UNKNOWN_PURPOSE = "unknown_purpose"
    DOMAIN_MISMATCH = "domain_mismatch"
    UNKNOWN_ISSUER = "unknown_issuer"
    KID_MISMATCH = "kid_mismatch"
    NO_KEY_FOR_PURPOSE = "no_key_for_purpose"
    KEY_NOT_YET_ACTIVE = "key_not_yet_active"
    KEY_EXPIRED = "key_expired"
    KEY_REVOKED = "key_revoked"
    NOT_YET_VALID = "not_yet_valid"
    SIGNATURE_EXPIRED = "signature_expired"
    PAYLOAD_DIGEST_MISMATCH = "payload_digest_mismatch"
    POLICY_DIGEST_MISMATCH = "policy_digest_mismatch"
    SIGNATURE_MISSING = "signature_missing"
    ED25519_INVALID = "ed25519_invalid"
    ML_DSA_65_INVALID = "ml_dsa_65_invalid"


class CryptoTrustError(ValueError):
    """Raised by the signer and by trust-file loading. Carries a Reason."""

    def __init__(self, reason: Reason, detail: str = "") -> None:
        super().__init__(f"{reason.value}: {detail}" if detail else reason.value)
        self.reason = reason


@dataclass(frozen=True)
class Verdict:
    reason: Reason
    purpose: str | None = None
    profile: str | None = None
    issuer_id: str | None = None
    kid_ed25519: str | None = None
    kid_ml_dsa_65: str | None = None

    @property
    def ok(self) -> bool:
        return self.reason is Reason.OK


@dataclass(frozen=True)
class KeyRecord:
    profile: str
    ed25519_public: bytes
    ml_dsa_65_public: bytes
    purposes: frozenset[str]
    active_from: datetime
    active_until: datetime | None
    revoked_at: datetime | None
    # Tenants this key may sign for; "*" covers all. Empty means no tenant binding (v2 registries).
    tenants: tuple[str, ...] = ()

    @property
    def kid_ed25519(self) -> str:
        return _kid(self.ed25519_public)

    @property
    def kid_ml_dsa_65(self) -> str:
        return _kid(self.ml_dsa_65_public)


@dataclass(frozen=True)
class TrustStore:
    issuers: Mapping[str, tuple[KeyRecord, ...]] = field(default_factory=dict)


class _Malformed(Exception):
    """Internal: a structural problem found while checking an envelope. Maps to Reason.MALFORMED."""


# ---------------------------------------------------------------- helpers


def _kid(public_key: bytes) -> str:
    return hashlib.sha256(public_key).hexdigest()


def _canonical_time(value: Any) -> datetime:
    if not isinstance(value, str) or not _TIMESTAMP.fullmatch(value):
        raise _Malformed(
            "timestamp must be canonical UTC 'YYYY-MM-DDTHH:MM:SSZ' with ASCII digits"
        )
    if value[17:19] == "60":
        raise _Malformed("leap seconds are not supported")
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError as exc:
        raise _Malformed("timestamp is not a valid date") from exc


def _digest_field(value: Any) -> str:
    if not isinstance(value, str) or not _HEX64.fullmatch(value):
        raise _Malformed("digest must be 64 lowercase hex characters")
    return value


def _b64_bytes(value: Any, length: int) -> bytes:
    if not isinstance(value, str):
        raise _Malformed("key or signature must be base64 text")
    try:
        data = base64.b64decode(value, validate=True)
    except (ValueError, TypeError) as exc:
        raise _Malformed("invalid base64") from exc
    if len(data) != length or base64.b64encode(data).decode("ascii") != value:
        raise _Malformed(f"expected {length} canonical base64 bytes")
    return data


def _domain_for(purpose: str) -> bytes:
    return REGISTRY["purposes"][purpose].encode("utf-8")


def signed_message(envelope: Mapping[str, Any]) -> bytes:
    """The bytes both signatures cover: the purpose domain, then canonical JSON of every field except signatures."""
    body = {k: v for k, v in envelope.items() if k != "signatures"}
    return _domain_for(body["purpose"]) + canonical_bytes(body)


def payload_digest(payload: Any) -> str:
    """SHA-256 of the canonical JSON of the payload. Payloads follow the export number rules: no floating-point
    numbers and no integers outside [-2^63, 2^64-1] (raises ValueError otherwise)."""
    _reject_unsupported_numbers(payload)
    return hashlib.sha256(canonical_bytes(payload)).hexdigest()


# ---------------------------------------------------------------- trust file


def _parse_tenants(value: Any) -> tuple[str, ...]:
    """Tenant binding of a v3 key: a non-empty list of distinct labels, or exactly "*". Ambiguity is refused."""
    if not isinstance(value, list):
        raise CryptoTrustError(Reason.MALFORMED, "tenants must be a list")
    if not value:
        raise CryptoTrustError(
            Reason.MALFORMED,
            "tenants must not be empty (a key without tenant binding is refused)",
        )
    out: list[str] = []
    for item in value:
        if not isinstance(item, str) or (item != "*" and not _LABEL.fullmatch(item)):
            raise CryptoTrustError(
                Reason.MALFORMED, "tenant must be a printable label or *"
            )
        if item in out:
            raise CryptoTrustError(Reason.MALFORMED, "duplicate tenant in key binding")
        out.append(item)
    if "*" in out and len(out) > 1:
        raise CryptoTrustError(
            Reason.MALFORMED,
            "* cannot be combined with named tenants (ambiguous binding)",
        )
    return tuple(out)


def key_for_envelope(trust: TrustStore, envelope: Any) -> KeyRecord | None:
    """The registry key an envelope names (issuer and key identifiers), if the registry holds it."""
    if not isinstance(envelope, dict):
        return None
    for record in trust.issuers.get(envelope.get("issuer_id"), ()):
        if record.kid_ed25519 == envelope.get(
            "kid_ed25519"
        ) and record.kid_ml_dsa_65 == envelope.get("kid_ml_dsa_65"):
            return record
    return None


def key_covers_tenants(key: KeyRecord, bundle_tenants: list[str]) -> str | None:
    """Tenant-scope check, mirroring Rust `key_covers_tenants`. Returns the refusal message, or None when covered."""
    if not key.tenants:
        return "signing key has no tenant binding; tenant-bound bundles refuse it"
    if not bundle_tenants:
        return "bundle names no tenant; a tenant-bound bundle must name its tenants"
    if "*" in key.tenants:
        return None
    for tenant in bundle_tenants:
        if tenant not in key.tenants:
            return f"signing key is not bound to tenant {tenant}"
    return None


def load_trust(document: Mapping[str, Any]) -> TrustStore:
    """Parse a trust file (schema aigov.crypto_trust.v2). Strict: unknown fields and unknown purposes or profiles
    are refused. Raises CryptoTrustError with Reason.MALFORMED, UNKNOWN_PROFILE or UNKNOWN_PURPOSE."""
    if (
        not isinstance(document, dict)
        or set(document) != TRUST_FILE_FIELDS
        or document.get("schema") not in (SCHEMA_TRUST, SCHEMA_TRUST_V3)
    ):
        raise CryptoTrustError(Reason.MALFORMED, "trust file schema")
    v3 = document["schema"] == SCHEMA_TRUST_V3
    issuers: dict[str, tuple[KeyRecord, ...]] = {}
    for issuer in document["issuers"]:
        if set(issuer) != TRUST_ISSUER_FIELDS or not isinstance(
            issuer["issuer_id"], str
        ):
            raise CryptoTrustError(Reason.MALFORMED, "issuer entry")
        if not _LABEL.fullmatch(issuer["issuer_id"]) or issuer["issuer_id"] in issuers:
            raise CryptoTrustError(Reason.MALFORMED, "issuer identifier")
        records = []
        for key in issuer["keys"]:
            if set(key) != (TRUST_KEY_FIELDS_V3 if v3 else TRUST_KEY_FIELDS):
                raise CryptoTrustError(Reason.MALFORMED, "key entry fields")
            tenants = _parse_tenants(key["tenants"]) if v3 else ()
            profile = key["profile"]
            if not isinstance(profile, str) or profile not in REGISTRY["profiles"]:
                raise CryptoTrustError(Reason.UNKNOWN_PROFILE, str(profile))
            purposes = key["purposes"]
            if (
                not isinstance(purposes, list)
                or not purposes
                or not all(isinstance(p, str) for p in purposes)
                or len(set(purposes)) != len(purposes)
            ):
                raise CryptoTrustError(
                    Reason.MALFORMED,
                    "purposes must be a non-empty list without duplicates",
                )
            for purpose in purposes:
                if purpose not in REGISTRY["purposes"]:
                    raise CryptoTrustError(Reason.UNKNOWN_PURPOSE, str(purpose))
            sizes = REGISTRY["profiles"][profile]["public_key_bytes"]
            try:
                records.append(
                    KeyRecord(
                        profile=profile,
                        ed25519_public=_b64_bytes(
                            key["ed25519_public_key_base64"], sizes["ed25519"]
                        ),
                        ml_dsa_65_public=_b64_bytes(
                            key["ml_dsa_65_public_key_base64"], sizes["ml_dsa_65"]
                        ),
                        purposes=frozenset(purposes),
                        tenants=tenants,
                        active_from=_canonical_time(key["active_from_utc"]),
                        active_until=None
                        if key["active_until_utc"] is None
                        else _canonical_time(key["active_until_utc"]),
                        revoked_at=None
                        if key["revoked_at_utc"] is None
                        else _canonical_time(key["revoked_at_utc"]),
                    )
                )
            except _Malformed as exc:
                raise CryptoTrustError(Reason.MALFORMED, str(exc)) from exc
        # No two keys of one issuer may share a component key: identity must be unambiguous.
        ed_keys = [r.ed25519_public for r in records]
        ml_keys = [r.ml_dsa_65_public for r in records]
        if len(set(ed_keys)) != len(ed_keys) or len(set(ml_keys)) != len(ml_keys):
            raise CryptoTrustError(
                Reason.MALFORMED, "duplicate component key in issuer"
            )
        issuers[issuer["issuer_id"]] = tuple(records)
    return TrustStore(issuers=issuers)


# ---------------------------------------------------------------- verification


def verify_envelope(
    envelope: Any,
    *,
    payload: Any,
    trust: TrustStore,
    now: datetime,
    allowed_profiles: Iterable[str] = DEFAULT_ALLOWED_PROFILES,
    policy_bundle_digest: str | None = None,
    key_time: datetime | None = None,
) -> Verdict:
    """Verify one envelope against a payload and a trust store. Returns a Verdict; never raises for a decision.

    Checks run in the order of docs/security/CRYPTO_TRUST_FORMAT.md section 5. The first failing check is the reason.
    Every required signature is checked; a valid Ed25519 signature alone is never accepted.

    The key window (active_from, active_until, revoked_at) is evaluated at `key_time` when given, and otherwise
    at the envelope's creation time. A runtime verifier passes its own clock as `key_time`: the creation time is
    signer-supplied and cannot establish that a key was valid, or was not yet revoked, when the envelope is used.
    """
    if now.tzinfo is None:
        raise ValueError("verification time must be timezone aware")
    if key_time is not None and key_time.tzinfo is None:
        raise ValueError("key time must be timezone aware")
    try:
        return _verify(
            envelope,
            payload,
            trust,
            now,
            tuple(allowed_profiles),
            policy_bundle_digest,
            key_time,
        )
    except _Malformed:
        return Verdict(Reason.MALFORMED)


def _verify(
    envelope, payload, trust, now, allowed_profiles, policy_bundle_digest, key_time=None
) -> Verdict:
    # 1. structure
    if (
        not isinstance(envelope, dict)
        or set(envelope) != ENVELOPE_FIELDS
        or envelope["schema"] != SCHEMA_ENVELOPE
    ):
        raise _Malformed("envelope fields or schema")
    if not isinstance(envelope["signatures"], dict):
        raise _Malformed("signatures must be an object")
    # 2. profile
    profile = envelope["profile"]
    if not isinstance(profile, str) or profile not in REGISTRY["profiles"]:
        return Verdict(Reason.UNKNOWN_PROFILE)
    if profile not in allowed_profiles:
        return Verdict(Reason.PROFILE_NOT_ALLOWED, profile=profile)
    # 3. purpose and domain
    purpose = envelope["purpose"]
    if purpose not in REGISTRY["purposes"]:
        return Verdict(Reason.UNKNOWN_PURPOSE, profile=profile)
    if envelope["domain"] != REGISTRY["purposes"][purpose]:
        return Verdict(Reason.DOMAIN_MISMATCH, purpose=purpose, profile=profile)
    signer = envelope["signer"]
    if (
        not isinstance(envelope["issuer_id"], str)
        or not isinstance(signer, str)
        or not _LABEL.fullmatch(signer)
    ):
        raise _Malformed(
            "issuer_id must be a string and signer a 1-256 printable ASCII label"
        )
    # 4. canonical times and digests
    created = _canonical_time(envelope["created_at_utc"])
    expires = (
        None
        if envelope["expires_at_utc"] is None
        else _canonical_time(envelope["expires_at_utc"])
    )
    payload_sha = _digest_field(envelope["payload_digest_sha256"])
    kid_ed, kid_ml = (
        _digest_field(envelope["kid_ed25519"]),
        _digest_field(envelope["kid_ml_dsa_65"]),
    )
    bundle_sha = envelope["policy_bundle_digest_sha256"]
    if bundle_sha is not None:
        _digest_field(bundle_sha)
    if purpose == "policy_bundle" and bundle_sha is None:
        raise _Malformed("policy_bundle envelopes must bind a bundle digest")
    # 5. time
    if created > now:
        return Verdict(Reason.NOT_YET_VALID, purpose=purpose, profile=profile)
    if expires is not None and expires <= created:
        raise _Malformed("expires_at_utc must be after created_at_utc")
    if expires is not None and expires <= now:
        return Verdict(Reason.SIGNATURE_EXPIRED, purpose=purpose, profile=profile)
    # 6. bundle binding
    if bundle_sha is not None and bundle_sha != policy_bundle_digest:
        return Verdict(Reason.POLICY_DIGEST_MISMATCH, purpose=purpose, profile=profile)
    # 7. payload binding
    try:
        expected_payload_sha = payload_digest(payload)
    except ValueError as exc:
        raise _Malformed("payload has unsupported numbers") from exc
    if payload_sha != expected_payload_sha:
        return Verdict(Reason.PAYLOAD_DIGEST_MISMATCH, purpose=purpose, profile=profile)
    # 8. issuer and keys
    records = trust.issuers.get(envelope["issuer_id"])
    if records is None:
        return Verdict(Reason.UNKNOWN_ISSUER, purpose=purpose, profile=profile)
    record = next(
        (r for r in records if r.kid_ed25519 == kid_ed and r.kid_ml_dsa_65 == kid_ml),
        None,
    )
    if record is None:
        return Verdict(
            Reason.KID_MISMATCH,
            purpose=purpose,
            profile=profile,
            issuer_id=envelope["issuer_id"],
        )
    base = {
        "purpose": purpose,
        "profile": profile,
        "issuer_id": envelope["issuer_id"],
        "kid_ed25519": kid_ed,
        "kid_ml_dsa_65": kid_ml,
    }
    if record.profile != profile:
        return Verdict(Reason.KID_MISMATCH, **base)
    if purpose not in record.purposes:
        return Verdict(Reason.NO_KEY_FOR_PURPOSE, **base)
    # The key must have been valid when the envelope was created. Evaluating at verification time instead would
    # refuse evidence made while the key was valid, and accept evidence made before the key became active.
    key_at = created if key_time is None else key_time
    if key_at < record.active_from:
        return Verdict(Reason.KEY_NOT_YET_ACTIVE, **base)
    if record.active_until is not None and key_at >= record.active_until:
        return Verdict(Reason.KEY_EXPIRED, **base)
    if record.revoked_at is not None and key_at >= record.revoked_at:
        return Verdict(Reason.KEY_REVOKED, **base)
    # 9. signatures: every signature the profile requires, each verified
    required = REGISTRY["profiles"][profile]["signatures"]
    sizes = REGISTRY["profiles"][profile]["signature_bytes"]
    signatures = envelope["signatures"]
    if not set(signatures) <= set(required):
        raise _Malformed("signature slot not defined by the profile")
    if set(signatures) != set(required):
        return Verdict(Reason.SIGNATURE_MISSING, **base)
    message = signed_message(envelope)
    try:
        ed_sig = _b64_bytes(signatures["ed25519"], sizes["ed25519"])
    except _Malformed:
        return Verdict(Reason.ED25519_INVALID, **base)
    try:
        ed25519_verify(record.ed25519_public, message, ed_sig)
    except ValueError:
        return Verdict(Reason.ED25519_INVALID, **base)
    try:
        ml_sig = _b64_bytes(signatures["ml_dsa_65"], sizes["ml_dsa_65"])
    except _Malformed:
        return Verdict(Reason.ML_DSA_65_INVALID, **base)
    try:
        ml_dsa_65_verify(record.ml_dsa_65_public, message, ml_sig)
    except ValueError:
        return Verdict(Reason.ML_DSA_65_INVALID, **base)
    return Verdict(Reason.OK, **base)


# ---------------------------------------------------------------- signing


def sign_envelope(
    *,
    purpose: str,
    issuer_id: str,
    signer: str,
    created_at_utc: str,
    expires_at_utc: str | None,
    payload: Any,
    ed25519_seed: bytes,
    ml_dsa_65_seed: bytes,
    trust: TrustStore,
    now: datetime,
    profile: str = "hybrid-v1",
    policy_bundle_digest: str | None = None,
) -> dict[str, Any]:
    """Sign a payload for a purpose. Refuses unless the key pair is trusted for this issuer, this profile, this purpose
    and currently valid (purpose-scoped signing). The result is verified before it is returned."""
    if purpose not in REGISTRY["purposes"]:
        raise CryptoTrustError(Reason.UNKNOWN_PURPOSE, purpose)
    if profile not in REGISTRY["profiles"]:
        raise CryptoTrustError(Reason.UNKNOWN_PROFILE, profile)
    if not _LABEL.fullmatch(signer):
        raise CryptoTrustError(Reason.MALFORMED, "signer label")
    ed_pub_b64, ml_pub_b64 = public_keys(ed25519_seed, ml_dsa_65_seed)
    ed_pub = base64.b64decode(ed_pub_b64)
    ml_pub = base64.b64decode(ml_pub_b64)
    record = next(
        (
            r
            for r in trust.issuers.get(issuer_id, ())
            if r.ed25519_public == ed_pub and r.ml_dsa_65_public == ml_pub
        ),
        None,
    )
    if record is None or record.profile != profile:
        raise CryptoTrustError(
            Reason.NO_KEY_FOR_PURPOSE,
            "key pair is not in the trust store for this issuer and profile",
        )
    if purpose not in record.purposes:
        raise CryptoTrustError(
            Reason.NO_KEY_FOR_PURPOSE, f"key is not scoped to {purpose}"
        )
    try:
        created = _canonical_time(created_at_utc)
    except _Malformed as exc:
        raise CryptoTrustError(Reason.MALFORMED, str(exc)) from exc
    if created < record.active_from:
        raise CryptoTrustError(
            Reason.KEY_NOT_YET_ACTIVE,
            "key is not yet active at the envelope creation time",
        )
    if record.active_until is not None and created >= record.active_until:
        raise CryptoTrustError(
            Reason.KEY_EXPIRED, "key had expired at the envelope creation time"
        )
    if record.revoked_at is not None and created >= record.revoked_at:
        raise CryptoTrustError(
            Reason.KEY_REVOKED,
            "key was revoked at or before the envelope creation time",
        )
    envelope: dict[str, Any] = {
        "schema": SCHEMA_ENVELOPE,
        "profile": profile,
        "purpose": purpose,
        "domain": REGISTRY["purposes"][purpose],
        "issuer_id": issuer_id,
        "signer": signer,
        "created_at_utc": created_at_utc,
        "expires_at_utc": expires_at_utc,
        "policy_bundle_digest_sha256": policy_bundle_digest,
        "payload_digest_sha256": payload_digest(payload),
        "kid_ed25519": record.kid_ed25519,
        "kid_ml_dsa_65": record.kid_ml_dsa_65,
    }
    message = signed_message(envelope)
    envelope["signatures"] = {
        "ed25519": base64.b64encode(ed25519_sign(ed25519_seed, message)).decode(
            "ascii"
        ),
        "ml_dsa_65": base64.b64encode(ml_dsa_65_sign(ml_dsa_65_seed, message)).decode(
            "ascii"
        ),
    }
    verdict = verify_envelope(
        envelope,
        payload=payload,
        trust=trust,
        now=now,
        allowed_profiles=(profile,),
        policy_bundle_digest=policy_bundle_digest,
    )
    if not verdict.ok:
        raise CryptoTrustError(verdict.reason, "the produced envelope did not verify")
    return envelope
