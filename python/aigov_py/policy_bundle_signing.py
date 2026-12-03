from __future__ import annotations

import base64
import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from nacl.signing import SigningKey, VerifyKey

from .canonical_json import canonical_bytes


def _sort_json_value(v: Any) -> Any:
    if isinstance(v, dict):
        return {k: _sort_json_value(v[k]) for k in sorted(v.keys())}
    if isinstance(v, list):
        return [_sort_json_value(x) for x in v]
    return v


def canonical_policy_payload_bytes(policy_doc: Dict[str, Any]) -> bytes:
    """
    Canonical bytes for policy signature payload:
    - JSON with keys sorted recursively
    - `signatures` field removed
    """
    doc = dict(policy_doc)
    doc.pop("signatures", None)
    canon = _sort_json_value(doc)
    return json.dumps(canon, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def policy_payload_digest_sha256_hex(policy_doc: Dict[str, Any]) -> str:
    return hashlib.sha256(canonical_policy_payload_bytes(policy_doc)).hexdigest()


# ---------------------------------------------------------------------------
# Signature record versions
#   v1 (no payload_version): digest covers the document only. Legacy, verify only.
#   v2: digest also binds issuer, signer, creation time and expiry. Legacy, verify only.
#   v3: digest also binds `alg` and `kid`. Written by this module.
# ---------------------------------------------------------------------------

POLICY_PAYLOAD_VERSION_V2 = 2
POLICY_PAYLOAD_VERSION_V3 = 3

# Strict allowlist. Anything else is refused, never tried as a fallback.
ALG_ED25519 = "Ed25519"
ALLOWED_SIGNATURE_ALGS = frozenset({ALG_ED25519})

_KID_RE = re.compile(r"^[0-9a-f]{64}$")


def key_id_for_public_key(public_key: bytes) -> str:
    """Key identifier: lowercase hex SHA-256 of the raw 32-byte Ed25519 public key."""
    if len(public_key) != 32:
        raise ValueError("Ed25519 public key must be 32 bytes")
    return hashlib.sha256(public_key).hexdigest()


def parse_rfc3339_utc(value: str) -> datetime:
    """Parse an RFC 3339 timestamp. An offset is required (same rule as the Rust verifier)."""
    text = str(value or "").strip()
    if not text:
        raise ValueError("timestamp must be non-empty")
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as e:
        raise ValueError(f"not an RFC 3339 timestamp: {value!r}") from e
    if parsed.tzinfo is None:
        raise ValueError(f"timestamp must include a timezone offset: {value!r}")
    return parsed.astimezone(timezone.utc)


def policy_signature_digest_v2(
    *,
    policy_digest_sha256: str,
    issuer_id: str,
    signer: str,
    created_at_utc: str,
    expires_at_utc: Optional[str],
) -> str:
    """Digest signed by a v2 policy record. Mirrors rust/src/policy_signing.rs::policy_signature_digest_v2."""
    value = {
        "payload_version": POLICY_PAYLOAD_VERSION_V2,
        "policy_digest_sha256": policy_digest_sha256,
        "issuer_id": issuer_id,
        "signer": signer,
        "created_at_utc": created_at_utc,
        "expires_at_utc": expires_at_utc,
    }
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def policy_signature_digest_v3(
    *,
    policy_digest_sha256: str,
    issuer_id: str,
    signer: str,
    created_at_utc: str,
    expires_at_utc: Optional[str],
    alg: str,
    kid: str,
) -> str:
    """Digest signed by a v3 policy record. Mirrors rust/src/policy_signing.rs::policy_signature_digest_v3."""
    value = {
        "payload_version": POLICY_PAYLOAD_VERSION_V3,
        "alg": alg,
        "kid": kid,
        "policy_digest_sha256": policy_digest_sha256,
        "issuer_id": issuer_id,
        "signer": signer,
        "created_at_utc": created_at_utc,
        "expires_at_utc": expires_at_utc,
    }
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


@dataclass(frozen=True)
class TrustRevocation:
    """A key that must not be used for signatures created at or after ``revoked_at_utc``."""

    kid: str
    revoked_at_utc: str


@dataclass(frozen=True)
class TrustEd25519:
    issuer_id: str
    pubkeys_base64: tuple[str, ...]
    revoked_keys: tuple[TrustRevocation, ...] = ()


def load_trust_from_env_json(raw: str) -> list[TrustEd25519]:
    t = (raw or "").strip()
    if not t:
        return []
    items = json.loads(t)
    if not isinstance(items, list):
        raise ValueError("trust JSON must be a list")
    out: list[TrustEd25519] = []
    for i, it in enumerate(items):
        if not isinstance(it, dict):
            raise ValueError(f"trust[{i}] must be an object")
        issuer_id = str(it.get("issuer_id") or "").strip()
        if not issuer_id:
            raise ValueError(f"trust[{i}].issuer_id must be non-empty")
        pks = it.get("pubkeys_base64")
        if not isinstance(pks, list) or not pks:
            raise ValueError(f"trust[{i}].pubkeys_base64 must be a non-empty list")
        revoked: list[TrustRevocation] = []
        raw_revoked = it.get("revoked_keys", [])
        if not isinstance(raw_revoked, list):
            raise ValueError(f"trust[{i}].revoked_keys must be a list when present")
        for j, r in enumerate(raw_revoked):
            if not isinstance(r, dict):
                raise ValueError(f"trust[{i}].revoked_keys[{j}] must be an object")
            kid = str(r.get("kid") or "").strip().lower()
            if not _KID_RE.match(kid):
                raise ValueError(f"trust[{i}].revoked_keys[{j}].kid must be 64 lowercase hex chars")
            revoked_at = str(r.get("revoked_at_utc") or "").strip()
            parse_rfc3339_utc(revoked_at)  # validates the timestamp
            revoked.append(TrustRevocation(kid=kid, revoked_at_utc=revoked_at))
        out.append(
            TrustEd25519(
                issuer_id=issuer_id,
                pubkeys_base64=tuple(str(x).strip() for x in pks),
                revoked_keys=tuple(revoked),
            )
        )
    return out


def _iter_verify_keys(trust: Iterable[TrustEd25519], issuer_id: str) -> Iterable[VerifyKey]:
    for vk, _kid in _iter_keys_with_ids(trust, issuer_id):
        yield vk


def _iter_keys_with_ids(trust: Iterable[TrustEd25519], issuer_id: str) -> Iterable[Tuple[VerifyKey, str]]:
    for t in trust:
        if t.issuer_id != issuer_id:
            continue
        for pk_b64 in t.pubkeys_base64:
            pk_bytes = base64.b64decode(pk_b64)
            yield VerifyKey(pk_bytes), key_id_for_public_key(pk_bytes)


def select_verify_key_by_kid(trust: Iterable[TrustEd25519], issuer_id: str, kid: str) -> VerifyKey:
    """Exactly one key for ``kid``. Never tries other keys of the issuer."""
    matches = [vk for vk, k in _iter_keys_with_ids(trust, issuer_id) if k == kid]
    if not matches:
        raise ValueError(f"no trusted key with kid {kid} for issuer {issuer_id}")
    if len(matches) > 1:
        raise ValueError(f"ambiguous trusted keys for kid {kid}")
    return matches[0]


def revocation_time_for(trust: Iterable[TrustEd25519], issuer_id: str, kid: str) -> Optional[datetime]:
    times: List[datetime] = []
    for t in trust:
        if t.issuer_id != issuer_id:
            continue
        for r in t.revoked_keys:
            if r.kid == kid:
                times.append(parse_rfc3339_utc(r.revoked_at_utc))
    return min(times) if times else None


def check_not_revoked(
    trust: Iterable[TrustEd25519],
    issuer_id: str,
    kid: str,
    created_at: Optional[datetime],
) -> None:
    """A signature made before the revocation time stays valid for archival verification.

    A signature made at or after the revocation time is refused. A record without a creation
    time (legacy v1) cannot be placed before the revocation, so it is refused for a revoked key.
    """
    revoked_at = revocation_time_for(trust, issuer_id, kid)
    if revoked_at is None:
        return
    if created_at is None:
        raise ValueError(f"key {kid} is revoked and the record carries no creation time")
    if created_at >= revoked_at:
        raise ValueError(f"key {kid} was revoked at {revoked_at.isoformat()}; signature created later")


def check_not_expired(expires_raw: Optional[str], as_of: datetime) -> None:
    """Expiry applies at the reference time ``as_of`` (live use: now; archival: the creation time)."""
    if expires_raw is None:
        return
    exp = parse_rfc3339_utc(expires_raw)
    if as_of >= exp:
        raise ValueError(f"policy signature expired at {expires_raw}")


def sign_policy_bundle_ed25519(
    policy_path: str | Path,
    *,
    out_path: str | Path,
    issuer_id: str,
    signer: str,
    private_key_base64: str,
    created_at_utc: str,
    expires_at_utc: Optional[str] = None,
) -> None:
    """Sign a policy bundle and write a v3 record (alg and kid bound into the signed digest)."""
    p = Path(policy_path)
    doc = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        raise ValueError("policy bundle must be a JSON object")
    if str(doc.get("schema") or "").strip() != "aigov.policy.v1":
        raise ValueError("unsupported policy schema (expected aigov.policy.v1)")
    issuer_obj = doc.get("issuer")
    if not isinstance(issuer_obj, dict) or str(issuer_obj.get("issuer_id") or "").strip() != issuer_id:
        raise ValueError("policy.issuer.issuer_id does not match --issuer-id")
    parse_rfc3339_utc(created_at_utc)
    if expires_at_utc is not None:
        parse_rfc3339_utc(expires_at_utc)

    sk = SigningKey(base64.b64decode(private_key_base64.strip()))
    kid = key_id_for_public_key(bytes(sk.verify_key))

    doc_digest = policy_payload_digest_sha256_hex(doc)
    record_digest = policy_signature_digest_v3(
        policy_digest_sha256=doc_digest,
        issuer_id=issuer_id,
        signer=signer,
        created_at_utc=created_at_utc,
        expires_at_utc=expires_at_utc,
        alg=ALG_ED25519,
        kid=kid,
    )
    sig_bytes = sk.sign(record_digest.encode("utf-8")).signature
    sig_b64 = base64.b64encode(sig_bytes).decode("ascii")

    sig_record: Dict[str, Any] = {
        "kind": "ed25519",
        "payload_version": POLICY_PAYLOAD_VERSION_V3,
        "alg": ALG_ED25519,
        "kid": kid,
        "signer": signer,
        "created_at_utc": created_at_utc,
        "expires_at_utc": expires_at_utc,
        "payload_digest_sha256": record_digest,
        "signature": {"encoding": "base64", "value": sig_b64},
        "sigstore": None,
    }

    sigs = doc.get("signatures")
    if sigs is None:
        doc["signatures"] = [sig_record]
    elif isinstance(sigs, list):
        doc["signatures"] = list(sigs) + [sig_record]
    else:
        raise ValueError("policy.signatures must be an array when present")

    out = Path(out_path)
    out.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _verify_policy_record(
    s: Dict[str, Any],
    *,
    doc_digest: str,
    issuer_id: str,
    trust: List[TrustEd25519],
    as_of: datetime,
) -> None:
    if str(s.get("kind") or "") != "ed25519":
        raise ValueError("unsupported signature kind")
    pv = s.get("payload_version")
    expires = s.get("expires_at_utc")
    expires_raw = str(expires).strip() if expires is not None else None
    sig = s.get("signature")
    if not isinstance(sig, dict) or str(sig.get("encoding") or "") != "base64":
        raise ValueError("unsupported signature encoding")
    sig_b64 = str(sig.get("value") or "").strip()
    if not sig_b64:
        raise ValueError("signature value empty")
    sig_bytes = base64.b64decode(sig_b64)
    recorded = str(s.get("payload_digest_sha256") or "").strip().lower()

    if pv == POLICY_PAYLOAD_VERSION_V3:
        # Strict path: the record names its algorithm and key; exactly that key verifies it.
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
        expected = policy_signature_digest_v3(
            policy_digest_sha256=doc_digest,
            issuer_id=issuer_id,
            signer=signer,
            created_at_utc=created_raw,
            expires_at_utc=expires_raw,
            alg=alg,
            kid=kid,
        )
        if recorded != expected:
            raise ValueError("policy signature payload_digest_sha256 mismatch")
        check_expiry_and_revocation(trust, issuer_id, kid, created, expires_raw, as_of)
        vk = select_verify_key_by_kid(trust, issuer_id, kid)
        try:
            vk.verify(expected.encode("utf-8"), sig_bytes)
        except Exception as e:  # noqa: BLE001
            raise ValueError(f"signature verification failed: {e or 'bad signature'}") from e
        return

    if pv is None:
        # Legacy v1: covers the document digest only. Expiry and creation time are unsigned,
        # so an expiry is refused. The key is found by trial, as before.
        if expires_raw is not None:
            raise ValueError("legacy policy signature cannot carry expires_at_utc; re-sign with payload_version 3")
        expected = doc_digest
        created: Optional[datetime] = None
    elif pv == POLICY_PAYLOAD_VERSION_V2:
        signer = str(s.get("signer") or "").strip()
        created_raw = str(s.get("created_at_utc") or "").strip()
        expected = policy_signature_digest_v2(
            policy_digest_sha256=doc_digest,
            issuer_id=issuer_id,
            signer=signer,
            created_at_utc=created_raw,
            expires_at_utc=expires_raw,
        )
        created = parse_rfc3339_utc(created_raw) if created_raw else None
    else:
        raise ValueError(f"unsupported policy signature payload_version {pv!r}")

    if recorded != expected:
        raise ValueError("policy signature payload_digest_sha256 mismatch")
    check_not_expired(expires_raw, as_of)

    last_err: Optional[str] = None
    for vk, kid in _iter_keys_with_ids(trust, issuer_id):
        try:
            vk.verify(expected.encode("utf-8"), sig_bytes)
        except Exception as e:  # noqa: BLE001
            last_err = str(e) or "verify failed"
            continue
        check_not_revoked(trust, issuer_id, kid, created)
        return
    raise ValueError(last_err or "no trusted key verified the signature")


def check_expiry_and_revocation(
    trust: Iterable[TrustEd25519],
    issuer_id: str,
    kid: str,
    created: datetime,
    expires_raw: Optional[str],
    as_of: datetime,
) -> None:
    check_not_expired(expires_raw, as_of)
    check_not_revoked(list(trust), issuer_id, kid, created)


def verify_policy_bundle_ed25519(
    policy_doc: Dict[str, Any],
    *,
    trust: Iterable[TrustEd25519],
    as_of: Optional[datetime] = None,
) -> None:
    """Verify a policy bundle.

    ``as_of`` is the reference time for expiry. ``None`` means now (live use, policy enforcement).
    For archival verification of a historical artifact, pass the record's creation time: the
    question then is whether the signature was valid when it was made, not whether it is still valid.
    """
    if str(policy_doc.get("schema") or "").strip() != "aigov.policy.v1":
        raise ValueError("unsupported policy schema (expected aigov.policy.v1)")
    issuer = policy_doc.get("issuer")
    if not isinstance(issuer, dict):
        raise ValueError("policy.issuer must be an object")
    issuer_id = str(issuer.get("issuer_id") or "").strip()
    if not issuer_id:
        raise ValueError("policy.issuer.issuer_id must be non-empty")

    sigs = policy_doc.get("signatures")
    if not isinstance(sigs, list) or not sigs:
        raise ValueError("policy is unsigned (signatures missing/empty)")

    trust_list = list(trust)
    reference = as_of if as_of is not None else datetime.now(timezone.utc)
    doc_digest = policy_payload_digest_sha256_hex(policy_doc)

    last_err: Optional[str] = None
    for s in sigs:
        if not isinstance(s, dict):
            last_err = "signature record must be an object"
            continue
        try:
            _verify_policy_record(
                s,
                doc_digest=doc_digest,
                issuer_id=issuer_id,
                trust=trust_list,
                as_of=reference,
            )
            return
        except ValueError as e:
            last_err = str(e)
    raise ValueError(last_err or "no valid signature found")
