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
    check_not_expired,
    check_not_revoked,
    key_id_for_public_key,
    load_trust_from_env_json,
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


def _reject_floats(value: Any) -> None:
    if isinstance(value, float):
        raise ValueError("signed exports must not contain floating-point numbers")
    if isinstance(value, dict):
        for v in value.values():
            _reject_floats(v)
    elif isinstance(value, list):
        for v in value:
            _reject_floats(v)


def document_digest_sha256(export_doc: dict[str, Any]) -> str:
    """SHA-256 of canonical JSON of the export without its ``signatures`` array (mirror of Rust)."""
    doc = {k: v for k, v in export_doc.items() if k != "signatures"}
    _reject_floats(doc)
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
) -> dict[str, Any]:
    """Sign an audit export JSON file and write the document with a ``signatures`` array."""

    p = Path(export_path)
    doc = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        raise ValueError("audit export must be a JSON object")
    validate_signed_audit_export_integrity(doc)

    parse_rfc3339_utc(created_at_utc)
    if expires_at_utc is not None:
        parse_rfc3339_utc(expires_at_utc)
    sk = SigningKey(base64.b64decode(private_key_base64.strip()))
    kid = key_id_for_public_key(bytes(sk.verify_key))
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


def _verify_legacy_export_record(
    export_doc: dict[str, Any],
    *,
    trust: Iterable[TrustEd25519],
    as_of: datetime,
) -> None:
    """Verify the single v1/v2 record in ``export_doc["signatures"]``. Key found by trial (legacy).

    v2 records bind issuer, signer, creation time and expiry. Legacy (unversioned) records bind
    only the content, so they must not carry an expiry.
    """
    sigs = export_doc.get("signatures")
    if not isinstance(sigs, list) or not sigs:
        raise ValueError("export is unsigned (signatures missing or empty)")

    now = as_of
    last_err: str | None = None
    for s in sigs:
        if not isinstance(s, dict):
            last_err = "signature record must be an object"
            continue
        if str(s.get("kind") or "") != SIGNATURE_KIND_ED25519:
            last_err = "unsupported signature kind"
            continue
        issuer_id = str(s.get("issuer_id") or "").strip()
        if not issuer_id:
            last_err = "signature issuer_id missing"
            continue
        expires_raw = s.get("expires_at_utc")
        if expires_raw is not None and (not isinstance(expires_raw, str) or not expires_raw.strip()):
            last_err = "signature expires_at_utc must be a non-empty string or null"
            continue
        version = s.get("payload_version")
        if version == PAYLOAD_VERSION_V2:
            signer = str(s.get("signer") or "").strip()
            created = str(s.get("created_at_utc") or "").strip()
            if not signer or not created:
                last_err = "signature signer and created_at_utc are required"
                continue
            digest = audit_export_signing_digest_v2(
                export_doc,
                issuer_id=issuer_id,
                signer=signer,
                created_at_utc=created,
                expires_at_utc=expires_raw,
            )
        elif version is None:
            if expires_raw is not None:
                last_err = "legacy signature cannot carry an expiry (its metadata is not signed)"
                continue
            digest = audit_export_payload_digest_sha256_hex(export_doc)
        else:
            last_err = f"unsupported signature payload_version {version!r}"
            continue

        if str(s.get("payload_digest_sha256") or "").strip().lower() != digest:
            last_err = "payload digest mismatch"
            continue
        sig = s.get("signature")
        if not isinstance(sig, dict) or str(sig.get("encoding") or "") != "base64":
            last_err = "unsupported signature encoding"
            continue
        sig_b64 = str(sig.get("value") or "").strip()
        if not sig_b64:
            last_err = "signature value empty"
            continue
        try:
            sig_bytes = base64.b64decode(sig_b64)
        except Exception as e:  # noqa: BLE001
            last_err = f"invalid signature base64: {e}"
            continue

        ok = False
        kid_found = ""
        for vk, kid in _iter_keys_with_ids(trust, issuer_id):
            try:
                vk.verify(digest.encode("utf-8"), sig_bytes)
                ok = True
                kid_found = kid
                break
            except Exception as e:  # noqa: BLE001
                last_err = str(e) or "verify failed"
        if not ok:
            continue
        try:
            created_for_revocation = (
                parse_rfc3339_utc(str(s.get("created_at_utc") or ""))
                if version == PAYLOAD_VERSION_V2
                else None
            )
            check_not_revoked(trust, issuer_id, kid_found, created_for_revocation)
        except ValueError as e:
            last_err = str(e)
            continue
        if expires_raw is not None:
            try:
                expires_at = _parse_rfc3339_utc(expires_raw)
            except ValueError:
                last_err = "signature expires_at_utc is not RFC 3339"
                continue
            if now >= expires_at:
                last_err = f"signature expired at {expires_raw.strip()}"
                continue
        return
    raise ValueError(last_err or "no valid export signature found")


def _verify_v3_export_record(
    export_doc: dict[str, Any],
    s: dict[str, Any],
    *,
    trust: list[TrustEd25519],
    as_of: datetime,
) -> None:
    """Strict v3 path: the record names its algorithm and key id; exactly that key verifies it."""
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
    created = parse_rfc3339_utc(created_raw)
    expires_field = s.get("expires_at_utc")
    if expires_field is not None and (not isinstance(expires_field, str) or not expires_field.strip()):
        raise ValueError("signature expires_at_utc must be a non-empty string or null")
    expires_raw = expires_field.strip() if isinstance(expires_field, str) else None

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

    check_not_expired(expires_raw, as_of)
    check_not_revoked(trust, issuer_id, kid, created)
    vk = select_verify_key_by_kid(trust, issuer_id, kid)
    try:
        vk.verify(expected.encode("utf-8"), sig_bytes)
    except Exception as e:  # noqa: BLE001
        raise ValueError(f"ed25519 verify failed: {e or 'bad signature'}") from e


def verify_audit_export_ed25519_signature(
    export_doc: dict[str, Any],
    *,
    trust: Iterable[TrustEd25519],
    as_of: datetime | None = None,
) -> None:
    """Verify at least one valid Ed25519 signature on the export.

    ``as_of`` is the reference time for expiry: ``None`` means now (live use). For archival
    verification pass the creation time of the record: the question is then whether the signature
    was valid when it was made. Revocation is judged against the record's creation time.
    """
    validate_signed_audit_export_integrity(export_doc)
    sigs = export_doc.get("signatures")
    if not isinstance(sigs, list) or not sigs:
        raise ValueError("export is unsigned (signatures missing or empty)")

    trust_list = list(trust)
    reference = as_of if as_of is not None else datetime.now(timezone.utc)
    last_err: str | None = None
    for s in sigs:
        if not isinstance(s, dict):
            last_err = "signature record must be an object"
            continue
        try:
            if s.get("payload_version") == PAYLOAD_VERSION_V3:
                _verify_v3_export_record(export_doc, s, trust=trust_list, as_of=reference)
            else:
                _verify_legacy_export_record(
                    {**export_doc, "signatures": [s]}, trust=trust_list, as_of=reference
                )
            return
        except ValueError as e:
            last_err = str(e)
    raise ValueError(last_err or "no valid export signature found")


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
