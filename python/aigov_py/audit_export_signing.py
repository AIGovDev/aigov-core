"""
Ed25519 signing and verification for ``aigov.audit_export.v1`` documents.

Signing is a post-export step: it does not modify append-only ledger semantics.
The canonical signing payload binds schema version, run_id, content hashes, and verdict.
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from nacl.signing import SigningKey, VerifyKey

from aigov_py.canonical_json import canonical_bytes
from aigov_py.policy_bundle_signing import (
    ALG_ED25519,
    ALLOWED_SIGNATURE_ALGS,
    TrustEd25519,
    _iter_keys_with_ids,
    is_expired_at,
    is_key_revoked,
    canonical_utc_timestamp,
    archival_status,
    enforce_key_window,
    key_id_for_public_key,
    key_lifecycle_fields,
    key_window_status,
    revocation_time,
    timestamp_outcome,
    load_trust_from_env_json,
    require_canonical_timestamp,
    parse_rfc3339_utc,
    select_verify_key_by_kid,
)
import re as _re

_KID_RE = _re.compile(r"^[0-9a-f]{64}$")
from aigov_py.portable_evidence_digest import portable_evidence_digest_v1

SUPPORTED_EXPORT_SCHEMA = "aigov.audit_export.v1"
SIGNATURE_KIND_ED25519 = "ed25519"


@dataclass(frozen=True)
class AuditExportSigningPayload:
    """Deterministic preimage fields for an export signature (excludes ``signatures``)."""

    schema_version: str
    run_id: str
    policy_version: str
    environment: str
    bundle_sha256: str
    events_content_sha256: str
    chain_head_record_sha256: str
    decision_verdict: str

    def as_dict(self) -> dict[str, str]:
        return {
            "schema_version": self.schema_version,
            "run_id": self.run_id,
            "policy_version": self.policy_version,
            "environment": self.environment,
            "bundle_sha256": self.bundle_sha256,
            "events_content_sha256": self.events_content_sha256,
            "chain_head_record_sha256": self.chain_head_record_sha256,
            "decision_verdict": self.decision_verdict,
        }


def export_run_id(export_doc: dict[str, Any]) -> str:
    run = export_doc.get("run")
    if not isinstance(run, dict):
        return ""
    return str(run.get("run_id") or "").strip()


def canonical_audit_export_signing_payload(export_doc: dict[str, Any]) -> AuditExportSigningPayload:
    """Build the deterministic preimage used for Ed25519 signing and verification."""

    doc = dict(export_doc)
    doc.pop("signatures", None)
    eh = doc.get("evidence_hashes")
    if not isinstance(eh, dict):
        eh = {}
    decision = doc.get("decision")
    if not isinstance(decision, dict):
        decision = {}
    chain_head = eh.get("chain_head_record_sha256")
    return AuditExportSigningPayload(
        schema_version=str(doc.get("schema_version") or "").strip(),
        run_id=export_run_id(doc),
        policy_version=str(doc.get("policy_version") or "").strip(),
        environment=str(doc.get("environment") or "").strip(),
        bundle_sha256=str(eh.get("bundle_sha256") or "").strip().lower(),
        events_content_sha256=str(eh.get("events_content_sha256") or "").strip().lower(),
        chain_head_record_sha256=str(chain_head or "").strip().lower()
        if chain_head is not None
        else "",
        decision_verdict=str(decision.get("verdict") or "").strip(),
    )


def audit_export_payload_digest_sha256_hex(export_doc: dict[str, Any]) -> str:
    """SHA-256 hex digest over canonical JSON of the signing payload."""

    payload = canonical_audit_export_signing_payload(export_doc)
    return hashlib.sha256(canonical_bytes(payload.as_dict())).hexdigest()


PAYLOAD_VERSION_V2 = 2
# v3 binds alg and kid (key identifier) into the signed digest, in addition to everything v2 binds.
PAYLOAD_VERSION_V3 = 3


def audit_export_signing_digest_v2(
    export_doc: dict[str, Any],
    *,
    issuer_id: str,
    signer: str,
    created_at_utc: str,
    expires_at_utc: str | None,
) -> str:
    """v2 digest binding issuer, signer, creation time, expiry and the whole document (mirror of Rust)."""
    obj: dict[str, Any] = dict(canonical_audit_export_signing_payload(export_doc).as_dict())
    obj["payload_version"] = PAYLOAD_VERSION_V2
    obj["issuer_id"] = issuer_id.strip()
    obj["signer"] = signer.strip()
    obj["created_at_utc"] = created_at_utc.strip()
    obj["expires_at_utc"] = expires_at_utc.strip() if expires_at_utc is not None else None
    obj["document_sha256"] = document_digest_sha256(export_doc)
    return hashlib.sha256(canonical_bytes(obj)).hexdigest()


def audit_export_signing_digest_v3(
    export_doc: dict[str, Any],
    *,
    issuer_id: str,
    signer: str,
    created_at_utc: str,
    expires_at_utc: str | None,
    alg: str,
    kid: str,
) -> str:
    """v3 digest: the v2 binding plus ``alg`` and ``kid``. Mirror of rust audit_export_signing_digest_v3."""
    obj: dict[str, Any] = dict(canonical_audit_export_signing_payload(export_doc).as_dict())
    obj["payload_version"] = PAYLOAD_VERSION_V3
    obj["alg"] = alg
    obj["kid"] = kid
    obj["issuer_id"] = issuer_id.strip()
    obj["signer"] = signer.strip()
    obj["created_at_utc"] = created_at_utc.strip()
    obj["expires_at_utc"] = expires_at_utc.strip() if expires_at_utc is not None else None
    obj["document_sha256"] = document_digest_sha256(export_doc)
    return hashlib.sha256(canonical_bytes(obj)).hexdigest()


# Interoperable integer range for signed export documents. Rust parses JSON integers into
# i64 or u64 and refuses anything else (it has no arbitrary-precision integers), so Python
# must refuse the same values. A value outside this range is refused, never converted.
EXPORT_INTEGER_MIN = -(2**63)
EXPORT_INTEGER_MAX = 2**64 - 1


def _reject_unsupported_numbers(value: Any) -> None:
    if isinstance(value, bool):
        return
    if isinstance(value, float):
        raise ValueError("signed exports must not contain floating-point numbers")
    if isinstance(value, int) and not (EXPORT_INTEGER_MIN <= value <= EXPORT_INTEGER_MAX):
        raise ValueError(
            f"signed exports must not contain integers outside "
            f"[{EXPORT_INTEGER_MIN}, {EXPORT_INTEGER_MAX}]"
        )
    if isinstance(value, dict):
        for v in value.values():
            _reject_unsupported_numbers(v)
    elif isinstance(value, list):
        for v in value:
            _reject_unsupported_numbers(v)


def document_digest_sha256(export_doc: dict[str, Any]) -> str:
    """SHA-256 of canonical JSON of the export without its ``signatures`` array (mirror of Rust)."""
    doc = {k: v for k, v in export_doc.items() if k != "signatures"}
    _reject_unsupported_numbers(doc)
    return hashlib.sha256(canonical_bytes(doc)).hexdigest()


def _parse_rfc3339_utc(value: str) -> datetime:
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        raise ValueError("timestamp must include a timezone offset")
    return parsed.astimezone(timezone.utc)


def _require_sha256_hex(label: str, value: str) -> str:
    v = (value or "").strip().lower()
    if len(v) != 64 or not all(c in "0123456789abcdef" for c in v):
        raise ValueError(f"{label} must be 64 lowercase hex characters")
    return v


def validate_export_schema_version(export_doc: dict[str, Any]) -> None:
    schema = str(export_doc.get("schema_version") or "").strip()
    if schema != SUPPORTED_EXPORT_SCHEMA:
        raise ValueError(
            f"unsupported export schema {schema!r} (expected {SUPPORTED_EXPORT_SCHEMA})"
        )


def validate_export_run_id_consistency(export_doc: dict[str, Any]) -> str:
    run_id = export_run_id(export_doc)
    if not run_id:
        raise ValueError("run.run_id is missing or empty")
    events = export_doc.get("evidence_events")
    if not isinstance(events, list):
        raise ValueError("evidence_events must be an array")
    for i, ev in enumerate(events):
        if not isinstance(ev, dict):
            raise ValueError(f"evidence_events[{i}] must be an object")
        ev_run = str(ev.get("run_id") or "").strip()
        if ev_run != run_id:
            raise ValueError(
                f"evidence_events[{i}].run_id {ev_run!r} inconsistent with run.run_id {run_id!r}"
            )
    return run_id


def validate_events_content_sha256(export_doc: dict[str, Any], *, run_id: str) -> None:
    eh = export_doc.get("evidence_hashes")
    if not isinstance(eh, dict):
        raise ValueError("evidence_hashes must be an object")
    declared = _require_sha256_hex(
        "evidence_hashes.events_content_sha256",
        str(eh.get("events_content_sha256") or ""),
    )
    events = export_doc.get("evidence_events")
    if not isinstance(events, list):
        raise ValueError("evidence_events must be an array")
    recomputed = portable_evidence_digest_v1(run_id, [dict(e) for e in events if isinstance(e, dict)])
    if recomputed != declared:
        raise ValueError(
            "events_content_sha256 mismatch: export evidence does not match recomputed digest"
        )


def validate_bundle_sha256_field(export_doc: dict[str, Any]) -> str:
    eh = export_doc.get("evidence_hashes")
    if not isinstance(eh, dict):
        raise ValueError("evidence_hashes must be an object")
    return _require_sha256_hex(
        "evidence_hashes.bundle_sha256",
        str(eh.get("bundle_sha256") or ""),
    )


def validate_signed_audit_export_integrity(export_doc: dict[str, Any]) -> AuditExportSigningPayload:
    """
    Structural and digest checks before signature verification.

    Does not verify Ed25519 signatures; use :func:`verify_signed_audit_export`.
    """

    validate_export_schema_version(export_doc)
    run_id = validate_export_run_id_consistency(export_doc)
    validate_events_content_sha256(export_doc, run_id=run_id)
    validate_bundle_sha256_field(export_doc)
    payload = canonical_audit_export_signing_payload(export_doc)
    if payload.run_id != run_id:
        raise ValueError("canonical signing payload run_id mismatch")
    return payload


def sign_audit_export_ed25519(
    export_path: str | Path,
    *,
    out_path: str | Path,
    issuer_id: str,
    signer: str,
    private_key_base64: str,
    created_at_utc: str,
    expires_at_utc: str | None = None,
    trust: Iterable[TrustEd25519] | None = None,
) -> dict[str, Any]:
    """Sign an audit export JSON file and write the document with a ``signatures`` array.

    With ``trust``, the signing key must be listed for the issuer, not revoked, and inside its
    configured active period now (same rule as policy signing).
    """

    p = Path(export_path)
    doc = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        raise ValueError("audit export must be a JSON object")
    validate_signed_audit_export_integrity(doc)

    created_at_utc = canonical_utc_timestamp(created_at_utc)
    if expires_at_utc is not None:
        expires_at_utc = canonical_utc_timestamp(expires_at_utc)
    sk = SigningKey(base64.b64decode(private_key_base64.strip()))
    kid = key_id_for_public_key(bytes(sk.verify_key))
    if trust is not None:
        trust_list = list(trust)
        if not any(kid == key_id_for_public_key(base64.b64decode(k)) for t in trust_list if t.issuer_id == issuer_id for k in t.pubkeys_base64):
            raise ValueError(f"signing key {kid} is not listed in the trust configuration for issuer {issuer_id}")
        if is_key_revoked(trust_list, issuer_id, kid):
            raise ValueError(f"signing key {kid} is revoked and must not sign")
        enforce_key_window(trust_list, issuer_id, kid, datetime.now(timezone.utc))
    digest = audit_export_signing_digest_v3(
        doc,
        issuer_id=issuer_id,
        signer=signer,
        created_at_utc=created_at_utc,
        expires_at_utc=expires_at_utc,
        alg=ALG_ED25519,
        kid=kid,
    )
    sig_bytes = sk.sign(digest.encode("utf-8")).signature
    sig_b64 = base64.b64encode(sig_bytes).decode("ascii")
    payload = canonical_audit_export_signing_payload(doc)

    sig_record: dict[str, Any] = {
        "kind": SIGNATURE_KIND_ED25519,
        "payload_version": PAYLOAD_VERSION_V3,
        "alg": ALG_ED25519,
        "kid": kid,
        "issuer_id": issuer_id.strip(),
        "signer": signer.strip(),
        "created_at_utc": created_at_utc.strip(),
        "expires_at_utc": expires_at_utc.strip() if expires_at_utc is not None else None,
        "payload_digest_sha256": digest,
        "canonical_payload": payload.as_dict(),
        "signature": {"encoding": "base64", "value": sig_b64},
    }

    sigs = doc.get("signatures")
    if sigs is None:
        doc["signatures"] = [sig_record]
    elif isinstance(sigs, list):
        doc["signatures"] = list(sigs) + [sig_record]
    else:
        raise ValueError("export.signatures must be an array when present")

    out = Path(out_path)
    out.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return doc


@dataclass(frozen=True)
class ExportRecordCheck:
    """Outcome of checking one export signature record.

    ``claimed_*`` fields are copied from the record and are NOT verified times.
    """

    index: int
    version: Optional[int]
    issuer_id: str
    kid: Optional[str]
    signature_valid: bool
    key_revoked: bool
    claimed_created_at_utc: Optional[str]
    claimed_expires_at_utc: Optional[str]
    error: Optional[str] = None
    key_activated_at_utc: Optional[str] = None
    max_active_signing_key_days: Optional[int] = None
    verified_signing_time_utc: Optional[str] = None
    timestamp_reason: Optional[str] = None
    window_at_verified_time: Optional[str] = None
    revoked_at_utc: Optional[str] = None
    time_trust: str = "none"
    revocation_status: Optional[str] = None
    policy_status: Optional[str] = None

    @property
    def signing_time_verified(self) -> bool:
        return self.verified_signing_time_utc is not None

    @property
    def status(self) -> str:
        return archival_status(
            signature_valid=self.signature_valid,
            key_revoked=self.key_revoked,
            verified_time=parse_rfc3339_utc(self.verified_signing_time_utc) if self.verified_signing_time_utc else None,
            revoked_at=parse_rfc3339_utc(self.revoked_at_utc) if self.revoked_at_utc else None,
            window_at_verified_time=self.window_at_verified_time,
            time_trust=self.time_trust,
        )


def _check_export_v3_record(
    export_doc: dict[str, Any],
    s: dict[str, Any],
    trust: list[TrustEd25519],
) -> tuple[str, str, Optional[str], Optional[str]]:
    """Strict v3 check. Returns (issuer_id, kid, claimed_created, claimed_expires). Raises ValueError."""
    issuer_id = str(s.get("issuer_id") or "").strip()
    if not issuer_id:
        raise ValueError("signature issuer_id missing")
    if str(s.get("kind") or "") != SIGNATURE_KIND_ED25519:
        raise ValueError("unsupported signature kind")
    alg = str(s.get("alg") or "")
    if alg not in ALLOWED_SIGNATURE_ALGS:
        raise ValueError(f"unsupported signature alg {alg!r}")
    kid = str(s.get("kid") or "").strip().lower()
    if not _KID_RE.match(kid):
        raise ValueError("signature kid must be 64 lowercase hex chars")
    signer = str(s.get("signer") or "").strip()
    created_raw = str(s.get("created_at_utc") or "").strip()
    if not signer or not created_raw:
        raise ValueError("signature signer and created_at_utc are required")
    require_canonical_timestamp(created_raw, "created_at_utc")
    expires_field = s.get("expires_at_utc")
    if expires_field is not None and (not isinstance(expires_field, str) or not expires_field.strip()):
        raise ValueError("signature expires_at_utc must be a non-empty string or null")
    expires_raw = expires_field.strip() if isinstance(expires_field, str) else None
    if expires_raw is not None:
        require_canonical_timestamp(expires_raw, "expires_at_utc")

    expected = audit_export_signing_digest_v3(
        export_doc,
        issuer_id=issuer_id,
        signer=signer,
        created_at_utc=created_raw,
        expires_at_utc=expires_raw,
        alg=alg,
        kid=kid,
    )
    recorded = str(s.get("payload_digest_sha256") or "").strip().lower()
    if recorded != expected:
        raise ValueError("payload digest mismatch")

    sig = s.get("signature")
    if not isinstance(sig, dict) or str(sig.get("encoding") or "") != "base64":
        raise ValueError("unsupported signature encoding")
    sig_b64 = str(sig.get("value") or "").strip()
    if not sig_b64:
        raise ValueError("signature value empty")
    sig_bytes = base64.b64decode(sig_b64)

    vk = select_verify_key_by_kid(trust, issuer_id, kid)
    try:
        vk.verify(expected.encode("utf-8"), sig_bytes)
    except Exception as e:  # noqa: BLE001
        raise ValueError(f"ed25519 verify failed: {e or 'bad signature'}") from e
    return issuer_id, kid, created_raw, expires_raw


def _check_export_legacy_record(
    export_doc: dict[str, Any],
    s: dict[str, Any],
    trust: list[TrustEd25519],
) -> tuple[str, str, Optional[str], Optional[str]]:
    """v1/v2 check. The key is found by trial among the issuer's keys (legacy formats name none)."""
    if str(s.get("kind") or "") != SIGNATURE_KIND_ED25519:
        raise ValueError("unsupported signature kind")
    issuer_id = str(s.get("issuer_id") or "").strip()
    if not issuer_id:
        raise ValueError("signature issuer_id missing")
    expires_field = s.get("expires_at_utc")
    if expires_field is not None and (not isinstance(expires_field, str) or not expires_field.strip()):
        raise ValueError("signature expires_at_utc must be a non-empty string or null")
    expires_raw = expires_field.strip() if isinstance(expires_field, str) else None
    version = s.get("payload_version")
    if version == PAYLOAD_VERSION_V2:
        signer = str(s.get("signer") or "").strip()
        created_raw = str(s.get("created_at_utc") or "").strip()
        if not signer or not created_raw:
            raise ValueError("signature signer and created_at_utc are required")
        parse_rfc3339_utc(created_raw)
        if expires_raw is not None:
            parse_rfc3339_utc(expires_raw)
        digest = audit_export_signing_digest_v2(
            export_doc,
            issuer_id=issuer_id,
            signer=signer,
            created_at_utc=created_raw,
            expires_at_utc=expires_raw,
        )
    elif version is None:
        if expires_raw is not None:
            raise ValueError("legacy signature cannot carry an expiry (its metadata is not signed)")
        created_raw = None
        digest = audit_export_payload_digest_sha256_hex(export_doc)
    else:
        raise ValueError(f"unsupported signature payload_version {version!r}")

    recorded = str(s.get("payload_digest_sha256") or "").strip().lower()
    if recorded != digest:
        raise ValueError("payload digest mismatch")
    sig = s.get("signature")
    if not isinstance(sig, dict) or str(sig.get("encoding") or "") != "base64":
        raise ValueError("unsupported signature encoding")
    sig_b64 = str(sig.get("value") or "").strip()
    if not sig_b64:
        raise ValueError("signature value empty")
    sig_bytes = base64.b64decode(sig_b64)

    last_err: str | None = None
    for vk, kid in _iter_keys_with_ids(trust, issuer_id):
        try:
            vk.verify(digest.encode("utf-8"), sig_bytes)
        except Exception as e:  # noqa: BLE001
            last_err = str(e) or "verify failed"
            continue
        return issuer_id, kid, created_raw, expires_raw
    raise ValueError(last_err or "no trusted key verified the signature")


def _check_export_record(
    export_doc: dict[str, Any],
    s: dict[str, Any],
    trust: list[TrustEd25519],
) -> tuple[Optional[int], str, str, Optional[str], Optional[str]]:
    """Dispatch by version. Returns (version, issuer_id, kid, claimed_created, claimed_expires)."""
    if s.get("payload_version") == PAYLOAD_VERSION_V3:
        issuer_id, kid, created, expires = _check_export_v3_record(export_doc, s, trust)
        return PAYLOAD_VERSION_V3, issuer_id, kid, created, expires
    issuer_id, kid, created, expires = _check_export_legacy_record(export_doc, s, trust)
    return s.get("payload_version"), issuer_id, kid, created, expires


def verify_audit_export_ed25519_signature(
    export_doc: dict[str, Any],
    *,
    trust: Iterable[TrustEd25519],
) -> None:
    """Live verification, used when an export is accepted now.

    Requires a valid signature by a trusted, non-revoked key, and a claimed expiry (if any) that
    has not passed at the current time. Raises ValueError otherwise.
    """
    validate_signed_audit_export_integrity(export_doc)
    sigs = export_doc.get("signatures")
    if not isinstance(sigs, list) or not sigs:
        raise ValueError("export is unsigned (signatures missing or empty)")

    trust_list = list(trust)
    now = datetime.now(timezone.utc)
    last_err: str | None = None
    for s in sigs:
        if not isinstance(s, dict):
            last_err = "signature record must be an object"
            continue
        try:
            _version, _issuer, kid, _created, expires = _check_export_record(export_doc, s, trust_list)
            if expires is not None and is_expired_at(expires, now):
                raise ValueError(f"signature expired at {expires}")
            enforce_key_window(trust_list, _issuer, kid, now)
            if is_key_revoked(trust_list, _issuer, kid):
                raise ValueError(f"key {kid} is revoked; signatures by this key are refused")
            return
        except ValueError as e:
            last_err = str(e)
    raise ValueError(last_err or "no valid export signature found")


def check_audit_export_archival(
    export_doc: dict[str, Any],
    *,
    trust: Iterable[TrustEd25519],
    timestamp_ca_file: str | None = None,
    timestamp_untrusted_file: str | None = None,
    timestamp_policy_oid: str | None = None,
    timestamp_crl_files: tuple[str, ...] = (),
) -> list[ExportRecordCheck]:
    """Archival check: report per record, do not decide.

    ``signature_valid`` is the cryptographic result. Times are claims and are never presented as
    verified. Expiry is not applied: it limits use, not the historical validity of a signature.
    """
    validate_signed_audit_export_integrity(export_doc)
    sigs = export_doc.get("signatures")
    if not isinstance(sigs, list) or not sigs:
        raise ValueError("export is unsigned (signatures missing or empty)")
    trust_list = list(trust)
    reports: list[ExportRecordCheck] = []
    for index, s in enumerate(sigs):
        if not isinstance(s, dict):
            reports.append(ExportRecordCheck(index, None, "", None, False, False, None, None, "record is not an object"))
            continue
        try:
            version, issuer_id, kid, created, expires = _check_export_record(export_doc, s, trust_list)
            activated, max_days = key_lifecycle_fields(trust_list, issuer_id, kid)
            outcome = timestamp_outcome(
                s,
                ca_file=timestamp_ca_file,
                untrusted_file=timestamp_untrusted_file,
                expected_policy_oid=timestamp_policy_oid,
                crl_files=timestamp_crl_files,
            )
            verified_time = outcome.verified_time
            revoked_at = revocation_time(trust_list, issuer_id, kid)
            window = key_window_status(trust_list, issuer_id, kid, verified_time) if verified_time else None
            reports.append(
                ExportRecordCheck(
                    index=index,
                    version=version,
                    issuer_id=issuer_id,
                    kid=kid,
                    signature_valid=True,
                    key_revoked=is_key_revoked(trust_list, issuer_id, kid),
                    claimed_created_at_utc=created,
                    claimed_expires_at_utc=expires,
                    key_activated_at_utc=activated,
                    max_active_signing_key_days=max_days,
                    verified_signing_time_utc=verified_time.strftime("%Y-%m-%dT%H:%M:%SZ") if verified_time else None,
                    timestamp_reason=outcome.reason,
                    window_at_verified_time=window,
                    revoked_at_utc=revoked_at.strftime("%Y-%m-%dT%H:%M:%SZ") if revoked_at else None,
                    time_trust=outcome.time_trust,
                    revocation_status=outcome.revocation_status,
                    policy_status=outcome.policy_status,
                )
            )
        except ValueError as e:
            reports.append(
                ExportRecordCheck(index, None, str(s.get("issuer_id") or ""), None, False, False, None, None, str(e))
            )
    return reports


def verify_signed_audit_export(
    export_doc: dict[str, Any],
    *,
    trust: Iterable[TrustEd25519],
) -> AuditExportSigningPayload:
    """Full verification: integrity checks + Ed25519 signature."""

    verify_audit_export_ed25519_signature(export_doc, trust=trust)
    return canonical_audit_export_signing_payload(export_doc)


__all__ = [
    "SUPPORTED_EXPORT_SCHEMA",
    "SIGNATURE_KIND_ED25519",
    "AuditExportSigningPayload",
    "TrustEd25519",
    "load_trust_from_env_json",
    "export_run_id",
    "canonical_audit_export_signing_payload",
    "audit_export_payload_digest_sha256_hex",
    "validate_export_schema_version",
    "validate_export_run_id_consistency",
    "validate_events_content_sha256",
    "validate_bundle_sha256_field",
    "validate_signed_audit_export_integrity",
    "sign_audit_export_ed25519",
    "verify_audit_export_ed25519_signature",
    "verify_signed_audit_export",
]
