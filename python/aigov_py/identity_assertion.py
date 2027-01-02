"""Python reference for identity assertions from the Compliance Engine identity gateway (Core's Rust module is authoritative).

Mirrors `rust/src/identity_assertion.rs` check for check, in the same order, with the same reason names. An assertion attests who
authenticated. It grants no execution authority. The vectors in `contracts/identity-assertion/` are checked against both
implementations.
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping, Optional

from aigov_py.canonical_json import canonical_bytes

DOMAIN = b"aigov-identity-assertion-v1\n"
AUDIENCE = "aigov-core"
TRUST_SCHEMA = "aigov.identity_gateway_trust.v1"
MAX_TTL_SECONDS = 300
MAX_SKEW_SECONDS = 30
_TIME = "%Y-%m-%dT%H:%M:%SZ"


class IdentityRefused(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class TrustError(Exception):
    pass


def _ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Strict Ed25519 verification. Uses the same primitive family as Core's trust layer."""
    from nacl.exceptions import BadSignatureError
    from nacl.signing import VerifyKey

    try:
        VerifyKey(public_key).verify(message, signature)
    except (BadSignatureError, ValueError):
        return False
    return True


def parse_utc(text: str) -> datetime:
    """The canonical form only: YYYY-MM-DDTHH:MM:SSZ. Leap seconds (:60) and any other shape are refused."""
    if not isinstance(text, str) or ":60Z" in text:
        raise ValueError(text)
    parsed = datetime.strptime(text, _TIME).replace(tzinfo=timezone.utc)
    if parsed.strftime(_TIME) != text:
        raise ValueError(text)
    return parsed


@dataclass(frozen=True)
class GatewayKey:
    key_id: str
    issuer: str
    public_key: bytes
    tenants: frozenset
    active_from: datetime
    active_until: Optional[datetime]
    revoked_at: Optional[datetime]


@dataclass(frozen=True)
class GatewayTrust:
    keys: tuple = field(default_factory=tuple)

    @staticmethod
    def load(doc: Mapping[str, Any]) -> "GatewayTrust":
        if doc.get("schema") != TRUST_SCHEMA:
            raise TrustError(f"trust document schema must be {TRUST_SCHEMA}")
        entries = doc.get("keys")
        if not isinstance(entries, list):
            raise TrustError("trust document has no keys array")
        keys: list[GatewayKey] = []
        for e in entries:
            key_id = e.get("key_id")
            if not isinstance(key_id, str) or not key_id:
                raise TrustError("key_id missing")
            if any(k.key_id == key_id for k in keys):
                raise TrustError(f"duplicate key_id {key_id}")
            issuer = e.get("issuer")
            if not isinstance(issuer, str) or not issuer:
                raise TrustError("issuer missing")
            try:
                raw = base64.b64decode(e["ed25519_public_key_base64"], validate=True)
            except (KeyError, binascii.Error, ValueError) as err:
                raise TrustError("public key is not standard base64") from err
            if len(raw) != 32:
                raise TrustError("public key must be 32 bytes")
            tenants = e.get("tenants")
            if not isinstance(tenants, list) or not tenants or not all(isinstance(t, str) and t for t in tenants):
                raise TrustError(f"key {key_id} must name at least one tenant")
            active_from = parse_utc(e["active_from_utc"])
            until = e.get("active_until_utc")
            active_until = None if until is None else parse_utc(until)
            revoked = e.get("revoked_at_utc")
            revoked_at = None if revoked is None else parse_utc(revoked)
            if active_until is not None and active_until <= active_from:
                raise TrustError(f"key {key_id}: active_until_utc must be after active_from_utc")
            keys.append(GatewayKey(key_id, issuer, raw, frozenset(tenants), active_from, active_until, revoked_at))
        return GatewayTrust(tuple(keys))

    def key(self, key_id: str) -> Optional[GatewayKey]:
        return next((k for k in self.keys if k.key_id == key_id), None)


def signing_input(claims: Mapping[str, Any]) -> bytes:
    return DOMAIN + canonical_bytes(dict(claims))


@dataclass(frozen=True)
class Verified:
    key_id: str
    issuer: str
    subject: str
    issued_at: datetime
    expires_at: datetime


def verify(assertion: Mapping[str, Any], trust: GatewayTrust, now: datetime, *, tenant: str, tool: str, args_binding_hash: str) -> Verified:
    """Verifies an assertion. Raises IdentityRefused with the first failing reason, in the order the Rust module uses."""
    key_id = assertion.get("key_id")
    claims = assertion.get("claims")
    sig_text = assertion.get("signature")
    if not isinstance(key_id, str) or not isinstance(claims, dict) or not isinstance(sig_text, str):
        raise IdentityRefused("malformed")
    try:
        sig = base64.b64decode(sig_text.strip(), validate=True)
    except (binascii.Error, ValueError) as err:
        raise IdentityRefused("malformed") from err
    key = trust.key(key_id)
    if key is None:
        raise IdentityRefused("unknown_key")
    if key.revoked_at is not None and key.revoked_at <= now:
        raise IdentityRefused("key_revoked")
    if now < key.active_from:
        raise IdentityRefused("key_not_yet_active")
    if key.active_until is not None and now >= key.active_until:
        raise IdentityRefused("key_expired")
    if tenant not in key.tenants:
        raise IdentityRefused("key_not_for_tenant")
    if len(sig) != 64 or not _ed25519_verify(key.public_key, signing_input(claims), sig):
        raise IdentityRefused("bad_signature")

    def text(name: str) -> str:
        v = claims.get(name)
        if not isinstance(v, str):
            raise IdentityRefused("malformed")
        return v

    iss, sub = text("iss"), text("sub")
    if iss != key.issuer:
        raise IdentityRefused("unknown_key")
    if text("aud") != AUDIENCE:
        raise IdentityRefused("audience_mismatch")
    if text("tenant") != tenant:
        raise IdentityRefused("tenant_mismatch")
    if text("tool_name") != tool:
        raise IdentityRefused("tool_mismatch")
    if text("args_binding_hash") != args_binding_hash:
        raise IdentityRefused("arguments_binding_mismatch")
    try:
        iat = parse_utc(text("iat"))
        exp = parse_utc(text("exp"))
    except ValueError as err:
        raise IdentityRefused("time_format") from err
    if (exp - iat).total_seconds() > MAX_TTL_SECONDS or exp <= iat:
        raise IdentityRefused("ttl_too_long")
    if (iat - now).total_seconds() > MAX_SKEW_SECONDS:
        raise IdentityRefused("not_yet_valid")
    if exp <= now:
        raise IdentityRefused("expired")
    return Verified(key_id, iss, sub, iat, exp)
