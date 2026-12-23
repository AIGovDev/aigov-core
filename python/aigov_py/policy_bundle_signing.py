from __future__ import annotations

import base64
import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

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
    # allow_nan=False: non-finite numbers are refused rather than written as NaN/Infinity tokens.
    return json.dumps(canon, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def policy_payload_digest_sha256_hex(policy_doc: Dict[str, Any]) -> str:
    return hashlib.sha256(canonical_policy_payload_bytes(policy_doc)).hexdigest()


# ---------------------------------------------------------------------------
# Signature record versions
#   v1 (no payload_version): digest covers the document only. Legacy, verify only.
#   v2: digest also binds issuer, signer, creation time and expiry. Legacy, verify only.
#   v3: digest also binds `alg` and `kid`. Written by this module.
#
# Times in a record (created_at_utc, expires_at_utc) are written by the signer. They are
# claims. Nothing in this repository establishes when a signature was actually produced.
# See docs/security/crypto-agility-and-pqc-plan.md, section "Time semantics".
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


def canonical_utc_timestamp(value: str) -> str:
    """Canonical form used in v3 digests: UTC, whole seconds, literal 'Z' (YYYY-MM-DDTHH:MM:SSZ)."""
    return parse_rfc3339_utc(value).strftime("%Y-%m-%dT%H:%M:%SZ")


def require_canonical_timestamp(value: str, label: str) -> str:
    """Refuse any other spelling of a v3 timestamp. Equal instants must not give different digests."""
    canonical = canonical_utc_timestamp(value)
    if str(value).strip() != canonical:
        raise ValueError(f"{label} must be canonical UTC 'YYYY-MM-DDTHH:MM:SSZ' (got {value!r})")
    return canonical


def is_expired_at(expires_raw: str, when: datetime) -> bool:
    """True when ``when`` is at or after the claimed expiry."""
    return when >= parse_rfc3339_utc(expires_raw)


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
    """A key listed as revoked in the trust configuration.

    ``revoked_at_utc`` is the operator's claim of when the key was retired. It is recorded for
    audit only. Live verification refuses every signature by a revoked key, whatever time the
    signature claims, because no trusted clock is available to order the two events.
    """

    kid: str
    revoked_at_utc: str


@dataclass(frozen=True)
class KeyActivation:
    """Operator-recorded activation time of a key (trust configuration, not signer data)."""

    kid: str
    activated_at_utc: str


@dataclass(frozen=True)
class TrustEd25519:
    issuer_id: str
    pubkeys_base64: tuple[str, ...]
    revoked_keys: tuple[TrustRevocation, ...] = ()
    # Maximum active period of a signing key, in days. None means no limit is configured.
    # Enforced from the trust configuration only; the signer cannot change it.
    max_active_signing_key_days: Optional[int] = None
    key_activations: tuple[KeyActivation, ...] = ()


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
        max_days_raw = it.get("max_active_signing_key_days")
        max_days: Optional[int] = None
        if max_days_raw is not None:
            if isinstance(max_days_raw, bool) or not isinstance(max_days_raw, int) or max_days_raw < 1:
                raise ValueError(f"trust[{i}].max_active_signing_key_days must be a positive integer")
            max_days = max_days_raw
        pubkeys = tuple(str(x).strip() for x in pks)
        known_kids = {key_id_for_public_key(base64.b64decode(k)) for k in pubkeys}
        activations: list[KeyActivation] = []
        raw_acts = it.get("key_activations", [])
        if not isinstance(raw_acts, list):
            raise ValueError(f"trust[{i}].key_activations must be a list when present")
        for j, a in enumerate(raw_acts):
            if not isinstance(a, dict):
                raise ValueError(f"trust[{i}].key_activations[{j}] must be an object")
            kid = str(a.get("kid") or "").strip().lower()
            if not _KID_RE.match(kid):
                raise ValueError(f"trust[{i}].key_activations[{j}].kid must be 64 lowercase hex chars")
            if kid not in known_kids:
                raise ValueError(f"trust[{i}].key_activations[{j}].kid is not a listed public key")
            activated = str(a.get("activated_at_utc") or "").strip()
            parse_rfc3339_utc(activated)
            activations.append(KeyActivation(kid=kid, activated_at_utc=activated))
        out.append(
            TrustEd25519(
                issuer_id=issuer_id,
                pubkeys_base64=pubkeys,
                revoked_keys=tuple(revoked),
                max_active_signing_key_days=max_days,
                key_activations=tuple(activations),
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


def is_key_revoked(trust: Iterable[TrustEd25519], issuer_id: str, kid: str) -> bool:
    return any(
        r.kid == kid
        for t in trust
        if t.issuer_id == issuer_id
        for r in t.revoked_keys
    )


def key_window_status(trust: Iterable[TrustEd25519], issuer_id: str, kid: str, when: datetime) -> str:
    """Active-period status of a key at reference time ``when`` (current time for live use).

    Returns one of: ``no_limit``, ``active``, ``not_yet_active``, ``max_age_exceeded``,
    ``no_activation_record``. Only ``no_limit`` and ``active`` allow use.
    """
    max_days: Optional[int] = None
    activations: List[KeyActivation] = []
    for t in trust:
        if t.issuer_id != issuer_id:
            continue
        if t.max_active_signing_key_days is not None:
            max_days = t.max_active_signing_key_days
        activations.extend(a for a in t.key_activations if a.kid == kid)
    if max_days is None:
        return "no_limit"
    if not activations:
        return "no_activation_record"
    activated = min(parse_rfc3339_utc(a.activated_at_utc) for a in activations)
    if when < activated:
        return "not_yet_active"
    if when >= activated + timedelta(days=max_days):
        return "max_age_exceeded"
    return "active"


def enforce_key_window(trust: Iterable[TrustEd25519], issuer_id: str, kid: str, when: datetime) -> None:
    status = key_window_status(list(trust), issuer_id, kid, when)
    if status not in ("no_limit", "active"):
        raise ValueError(f"signing key {kid} is not usable: {status}")


def sign_policy_bundle_ed25519(
    policy_path: str | Path,
    *,
    out_path: str | Path,
    issuer_id: str,
    signer: str,
    private_key_base64: str,
    created_at_utc: str,
    expires_at_utc: Optional[str] = None,
    trust: Optional[Iterable[TrustEd25519]] = None,
) -> None:
    """Sign a policy bundle and write a v3 record (alg and kid bound into the signed digest).

    When ``trust`` is given, the signing key must be listed for the issuer, not revoked, and inside
    its configured active period at the current time. Without ``trust`` no key-lifecycle check runs;
    the CLI always passes the trust configuration.
    """
    p = Path(policy_path)
    doc = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        raise ValueError("policy bundle must be a JSON object")
    if str(doc.get("schema") or "").strip() != "aigov.policy.v1":
        raise ValueError("unsupported policy schema (expected aigov.policy.v1)")
    issuer_obj = doc.get("issuer")
    if not isinstance(issuer_obj, dict) or str(issuer_obj.get("issuer_id") or "").strip() != issuer_id:
        raise ValueError("policy.issuer.issuer_id does not match --issuer-id")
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


@dataclass(frozen=True)
class RecordCheck:
    """Outcome of checking one policy signature record.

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
    # Key lifecycle as configured in the trust store (operator data). Whether the signature was
    # made inside the window is NOT established unless signing_time_verified is True.
    key_activated_at_utc: Optional[str] = None
    max_active_signing_key_days: Optional[int] = None
    # Set only from a verified RFC 3161 token (see aigov_py.rfc3161). Empty otherwise.
    verified_signing_time_utc: Optional[str] = None
    timestamp_reason: Optional[str] = None
    window_at_verified_time: Optional[str] = None
    revoked_at_utc: Optional[str] = None
    # none | not_verified | partially_verified | verified | rejected (see aigov_py.rfc3161)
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


def archival_status(*, signature_valid, key_revoked, verified_time, revoked_at, window_at_verified_time,
                    time_trust: str = "none") -> str:
    """Status vocabulary shared by policy and export archival reports.

    Time-based statuses appear only when ``verified_time`` comes from a verified timestamp. A
    ``partially_verified`` timestamp (revocation unknown, or no policy configured) is never reported as
    fully verified. A ``rejected`` timestamp (TSA certificate revoked at genTime, or policy mismatch)
    establishes no time at all.
    """
    if not signature_valid:
        return "invalid"
    if time_trust == "rejected":
        return "timestamp_rejected"
    if verified_time is not None:
        if revoked_at is not None and verified_time >= revoked_at:
            return "signed_after_revocation"
        if window_at_verified_time not in (None, "no_limit", "active"):
            return "signed_outside_active_period"
        if time_trust == "partially_verified":
            return "signature_valid_time_partially_verified"
        return "signature_valid_time_verified"
    if key_revoked:
        return "key_revoked_time_unverified"
    return "signature_valid_time_unverified"


def revocation_time(trust: Iterable[TrustEd25519], issuer_id: str, kid: str) -> Optional[datetime]:
    times = [
        parse_rfc3339_utc(r.revoked_at_utc)
        for t in trust
        if t.issuer_id == issuer_id
        for r in t.revoked_keys
        if r.kid == kid
    ]
    return min(times) if times else None


@dataclass(frozen=True)
class TimeOutcome:
    verified_time: Optional[datetime]
    time_trust: str
    reason: str
    revocation_status: Optional[str] = None
    policy_status: Optional[str] = None


def timestamp_outcome(
    record: Dict[str, Any],
    *,
    ca_file: Optional[str],
    untrusted_file: Optional[str] = None,
    expected_policy_oid: Optional[str] = None,
    crl_files: Sequence[str] = (),
) -> TimeOutcome:
    """Outcome of a record's RFC 3161 timestamp. Only a verified token (fully or partially) yields a time."""
    ts = record.get("timestamp")
    if ts is None:
        return TimeOutcome(None, "none", "no timestamp")
    if not isinstance(ts, dict) or ts.get("type") != "rfc3161":
        return TimeOutcome(None, "not_verified", "unsupported timestamp type")
    if ca_file is None:
        return TimeOutcome(None, "not_verified", "no timestamp trust root configured")
    from .rfc3161 import verify_signature_timestamp

    try:
        result = verify_signature_timestamp(
            str(record["signature"]["value"]),
            str(ts["token_base64"]),
            int(ts["nonce"]),
            ca_file=ca_file,
            untrusted_file=untrusted_file,
            expected_policy_oid=expected_policy_oid,
            crl_files=crl_files,
        )
    except (KeyError, TypeError, ValueError) as e:
        return TimeOutcome(None, "not_verified", f"timestamp malformed: {e}")
    time_trust = result.time_trust
    verified_time = result.gen_time_utc if result.verified else None
    return TimeOutcome(verified_time, time_trust, result.reason, result.revocation_status, result.policy_status)


def key_lifecycle_fields(trust: Iterable[TrustEd25519], issuer_id: str, kid: Optional[str]) -> Tuple[Optional[str], Optional[int]]:
    """(activated_at_utc, max_active_signing_key_days) recorded in trust for this issuer and key."""
    trust_list = list(trust)
    max_days = None
    activated: List[str] = []
    for t in trust_list:
        if t.issuer_id != issuer_id:
            continue
        if t.max_active_signing_key_days is not None:
            max_days = t.max_active_signing_key_days
        activated.extend(a.activated_at_utc for a in t.key_activations if a.kid == kid)
    return (min(activated, key=parse_rfc3339_utc) if activated else None), max_days


def _check_policy_record_signature(
    s: Dict[str, Any],
    *,
    doc_digest: str,
    issuer_id: str,
    trust: List[TrustEd25519],
) -> Tuple[Optional[int], str, Optional[str], Optional[str]]:
    """Cryptographic and digest check of one record. No time or revocation decision here.

    Returns (version, kid, claimed_created_at_utc, claimed_expires_at_utc). Raises ValueError.
    """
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
        require_canonical_timestamp(created_raw, "created_at_utc")
        if expires_raw is not None:
            require_canonical_timestamp(expires_raw, "expires_at_utc")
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
        vk = select_verify_key_by_kid(trust, issuer_id, kid)
        try:
            vk.verify(expected.encode("utf-8"), sig_bytes)
        except Exception as e:  # noqa: BLE001
            raise ValueError(f"signature verification failed: {e or 'bad signature'}") from e
        return POLICY_PAYLOAD_VERSION_V3, kid, created_raw, expires_raw

    if pv is None:
        # Legacy v1: covers the document digest only. Expiry and creation time are unsigned,
        # so an expiry is refused. The key is found by trial, as before.
        if expires_raw is not None:
            raise ValueError("legacy policy signature cannot carry expires_at_utc; re-sign with payload_version 3")
        expected = doc_digest
        created_raw: Optional[str] = None
    elif pv == POLICY_PAYLOAD_VERSION_V2:
        signer = str(s.get("signer") or "").strip()
        created_raw = str(s.get("created_at_utc") or "").strip() or None
        if created_raw is not None:
            parse_rfc3339_utc(created_raw)
        expected = policy_signature_digest_v2(
            policy_digest_sha256=doc_digest,
            issuer_id=issuer_id,
            signer=signer,
            created_at_utc=created_raw or "",
            expires_at_utc=expires_raw,
        )
    else:
        raise ValueError(f"unsupported policy signature payload_version {pv!r}")

    if recorded != expected:
        raise ValueError("policy signature payload_digest_sha256 mismatch")

    last_err: Optional[str] = None
    for vk, kid in _iter_keys_with_ids(trust, issuer_id):
        try:
            vk.verify(expected.encode("utf-8"), sig_bytes)
        except Exception as e:  # noqa: BLE001
            last_err = str(e) or "verify failed"
            continue
        return pv, kid, created_raw, expires_raw
    raise ValueError(last_err or "no trusted key verified the signature")


def verify_policy_bundle_ed25519(
    policy_doc: Dict[str, Any],
    *,
    trust: Iterable[TrustEd25519],
) -> None:
    """Live verification, used when a policy is enforced now.

    Requires a valid signature by a trusted, non-revoked key, and a claimed expiry (if any) that
    has not passed at the current time. Raises ValueError otherwise.
    """
    issuer_id, sigs, doc_digest = _policy_context(policy_doc)
    trust_list = list(trust)
    now = datetime.now(timezone.utc)

    last_err: Optional[str] = None
    for s in sigs:
        if not isinstance(s, dict):
            last_err = "signature record must be an object"
            continue
        try:
            _version, kid, _created, expires = _check_policy_record_signature(
                s, doc_digest=doc_digest, issuer_id=issuer_id, trust=trust_list
            )
            if expires is not None and is_expired_at(expires, now):
                raise ValueError(f"policy signature expired at {expires}")
            enforce_key_window(trust_list, issuer_id, kid, now)
            if is_key_revoked(trust_list, issuer_id, kid):
                raise ValueError(f"key {kid} is revoked; signatures by this key are refused")
            return
        except ValueError as e:
            last_err = str(e)
    raise ValueError(last_err or "no valid signature found")


def check_policy_bundle_archival(
    policy_doc: Dict[str, Any],
    *,
    trust: Iterable[TrustEd25519],
    timestamp_ca_file: Optional[str] = None,
    timestamp_untrusted_file: Optional[str] = None,
    timestamp_policy_oid: Optional[str] = None,
    timestamp_crl_files: Sequence[str] = (),
) -> List[RecordCheck]:
    """Archival check: report per record, do not decide.

    ``signature_valid`` is the cryptographic result. Times are claims: the report never says a
    signature was produced before an expiry or a revocation. Expiry is not applied here, because
    expiry limits use, not the historical validity of a signature.
    """
    issuer_id, sigs, doc_digest = _policy_context(policy_doc)
    trust_list = list(trust)
    reports: List[RecordCheck] = []
    for index, s in enumerate(sigs):
        if not isinstance(s, dict):
            reports.append(RecordCheck(index, None, issuer_id, None, False, False, None, None, "record is not an object"))
            continue
        try:
            version, kid, created, expires = _check_policy_record_signature(
                s, doc_digest=doc_digest, issuer_id=issuer_id, trust=trust_list
            )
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
                RecordCheck(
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
                    time_trust=outcome.time_trust,
                    revocation_status=outcome.revocation_status,
                    policy_status=outcome.policy_status,
                    revoked_at_utc=revoked_at.strftime("%Y-%m-%dT%H:%M:%SZ") if revoked_at else None,
                )
            )
        except ValueError as e:
            reports.append(
                RecordCheck(index, None, issuer_id, None, False, False, None, None, str(e))
            )
    return reports


def _policy_context(policy_doc: Dict[str, Any]) -> Tuple[str, List[Any], str]:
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
    return issuer_id, sigs, policy_payload_digest_sha256_hex(policy_doc)
