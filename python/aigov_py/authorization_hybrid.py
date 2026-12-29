"""Python reference for hybrid-signed authorizations, human approvals and revocations (Phase 4).

Mirrors `rust/src/authorization_hybrid.rs`: the same verification order and the same refusal reasons. Each artifact is a trust-layer
envelope under its own purpose; verification is fail closed. Shared vectors (`contracts/phase4/vectors.json`) are checked by both
implementations.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from aigov_py.canonical_json import canonical_bytes
from aigov_py.crypto_trust import (
    Reason,
    TrustStore,
    key_covers_tenants,
    key_for_envelope,
    payload_digest,
    verify_envelope,
)

APPROVAL_SCHEMA = "aigov.human_approval.v1"
APPROVAL_PURPOSE = "human_approval"
AUTH_SCHEMA = "aigov.execution_authorization.v2"
AUTH_PURPOSE = "execution_authorization"
REVOCATION_SCHEMA = "aigov.authorization_revocation.v1"
REVOCATION_PURPOSE = "authorization_revocation"
APPROVAL_REVOCATION_SCHEMA = "aigov.approval_revocation.v1"
APPROVAL_REVOCATION_PURPOSE = "approval_revocation"
PROFILES = ("hybrid-v1",)


class AuthRefused(Exception):
    """A verification refusal. The message is the reason, in the same words as the Rust verifier."""


@dataclass(frozen=True)
class Action:
    tenant: str
    tool_name: str
    args_binding_hash: str
    executor_audience: str


@dataclass(frozen=True)
class Times:
    now: datetime
    key_time: datetime


@dataclass
class KnownState:
    revoked: set[str] = field(default_factory=set)
    consumed: set[str] = field(default_factory=set)
    # Approval ids revoked for the tenant as of the verifier time (aigov.approval_revocation.v1).
    revoked_approvals: set[str] = field(default_factory=set)


def args_binding(args: Any) -> str:
    return payload_digest(args)


def _time(value: Any) -> datetime:
    if not isinstance(value, str):
        raise AuthRefused("malformed timestamp")
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=_UTC)
    except ValueError as exc:
        raise AuthRefused("malformed timestamp") from exc


from datetime import UTC as _UTC


def _tenant_scope(trust: TrustStore, envelope: Mapping[str, Any], tenant: str) -> None:
    key = key_for_envelope(trust, envelope)
    if key is None:
        raise AuthRefused("signing key is not in the trust root")
    if key_covers_tenants(key, [tenant]) is not None:
        raise AuthRefused("tenant_not_covered")


def _verify_checked(
    envelope: Mapping[str, Any],
    payload: Mapping[str, Any],
    purpose: str,
    schema: str,
    trust: TrustStore,
    times: Times,
) -> None:
    if envelope.get("purpose") != purpose:
        raise AuthRefused(f"not signed for the {purpose} purpose")
    if payload.get("schema") != schema:
        raise AuthRefused(f"unknown schema for {purpose}")
    verdict = verify_envelope(
        envelope,
        payload=payload,
        trust=trust,
        now=times.now,
        allowed_profiles=PROFILES,
        key_time=times.key_time,
    )
    if verdict.reason is not Reason.OK:
        raise AuthRefused(verdict.reason.value)
    _tenant_scope(trust, envelope, payload.get("tenant_id", ""))


def build_approval(
    approval_id: str,
    tenant: str,
    approver_id: str,
    tool_name: str,
    args_binding_hash: str,
    approved_at_utc: str,
    expires_at_utc: str,
) -> dict[str, Any]:
    return {
        "schema": APPROVAL_SCHEMA,
        "approval_id": approval_id,
        "tenant_id": tenant,
        "approver_id": approver_id,
        "tool_name": tool_name,
        "args_binding_hash": args_binding_hash,
        "approved_at_utc": approved_at_utc,
        "expires_at_utc": expires_at_utc,
    }


def verify_approval(
    envelope: Mapping[str, Any],
    payload: Mapping[str, Any],
    trust: TrustStore,
    times: Times,
    action: Action,
) -> None:
    try:
        _verify_checked(
            envelope, payload, APPROVAL_PURPOSE, APPROVAL_SCHEMA, trust, times
        )
        if payload.get("tenant_id") != action.tenant:
            raise AuthRefused("approval: tenant_mismatch")
        if payload.get("tool_name") != action.tool_name:
            raise AuthRefused("approval: action_mismatch")
        if payload.get("args_binding_hash") != action.args_binding_hash:
            raise AuthRefused("approval: argument_mismatch")
        if _time(payload.get("approved_at_utc")) > times.now:
            raise AuthRefused("approval: not_yet_valid")
        if times.now >= _time(payload.get("expires_at_utc")):
            raise AuthRefused("approval: approval_expired")
    except AuthRefused as exc:
        if str(exc).startswith("approval:"):
            raise
        raise AuthRefused(f"approval: {exc}") from exc


def build_authorization(
    authorization_id: str,
    tenant: str,
    run_id: str,
    tool_name: str,
    args_binding_hash: str,
    executor_audience: str,
    approval_id: str,
    issued_at_utc: str,
    expires_at_utc: str,
) -> dict[str, Any]:
    return {
        "schema": AUTH_SCHEMA,
        "authorization_id": authorization_id,
        "tenant_id": tenant,
        "run_id": run_id,
        "tool_name": tool_name,
        "args_binding_hash": args_binding_hash,
        "executor_audience": executor_audience,
        "approval_id": approval_id,
        "issued_at_utc": issued_at_utc,
        "expires_at_utc": expires_at_utc,
    }


def verify_authorization(
    envelope: Mapping[str, Any],
    payload: Mapping[str, Any],
    approval_envelope: Mapping[str, Any],
    approval_payload: Mapping[str, Any],
    trust: TrustStore,
    times: Times,
    action: Action,
    state: KnownState,
) -> str:
    _verify_checked(envelope, payload, AUTH_PURPOSE, AUTH_SCHEMA, trust, times)
    auth_id = str(payload.get("authorization_id", ""))
    if payload.get("tenant_id") != action.tenant:
        raise AuthRefused("tenant_mismatch")
    if payload.get("tool_name") != action.tool_name:
        raise AuthRefused("action_mismatch")
    if payload.get("args_binding_hash") != action.args_binding_hash:
        raise AuthRefused("argument_mismatch")
    if payload.get("executor_audience") != action.executor_audience:
        raise AuthRefused("audience_mismatch")
    if _time(payload.get("issued_at_utc")) > times.now:
        raise AuthRefused("not_yet_valid")
    expires = _time(payload.get("expires_at_utc"))
    if times.now >= expires:
        raise AuthRefused("authorization_expired")
    if auth_id in state.revoked:
        raise AuthRefused("authorization_revoked")
    if auth_id in state.consumed:
        raise AuthRefused("authorization_replayed")
    verify_approval(approval_envelope, approval_payload, trust, times, action)
    if payload.get("approval_id") != approval_payload.get("approval_id"):
        raise AuthRefused("approval_mismatch")
    if approval_payload.get("approval_id") in state.revoked_approvals:
        raise AuthRefused("approval_revoked")
    if expires > _time(approval_payload.get("expires_at_utc")):
        raise AuthRefused("authorization_outlives_approval")
    return auth_id


def build_revocation(
    revocation_id: str, tenant: str, ids: Iterable[str], effective_at_utc: str
) -> dict[str, Any]:
    return {
        "schema": REVOCATION_SCHEMA,
        "revocation_id": revocation_id,
        "tenant_id": tenant,
        "revoked_authorization_ids": list(ids),
        "effective_at_utc": effective_at_utc,
    }


def revoked_ids(
    envelope: Mapping[str, Any],
    payload: Mapping[str, Any],
    trust: TrustStore,
    times: Times,
    tenant: str,
) -> set[str]:
    try:
        _verify_checked(
            envelope, payload, REVOCATION_PURPOSE, REVOCATION_SCHEMA, trust, times
        )
    except AuthRefused as exc:
        raise AuthRefused(f"revocation: {exc}") from exc
    if payload.get("tenant_id") != tenant:
        raise AuthRefused("revocation: tenant_mismatch")
    if _time(payload.get("effective_at_utc")) > times.now:
        return set()
    return set(payload.get("revoked_authorization_ids", []))


def build_approval_revocation(
    revocation_id: str,
    tenant: str,
    approval_ids: Iterable[str],
    effective_at_utc: str,
) -> dict[str, Any]:
    """The approval revocation payload. Signed with the approval_revocation purpose by a Core key, never by the Compliance Engine."""
    return {
        "schema": APPROVAL_REVOCATION_SCHEMA,
        "revocation_id": revocation_id,
        "tenant_id": tenant,
        "revoked_approval_ids": sorted(set(approval_ids)),
        "effective_at_utc": effective_at_utc,
    }


def approval_revoked_ids(
    envelope: Mapping[str, Any],
    payload: Mapping[str, Any],
    trust: TrustStore,
    times: Times,
    tenant: str,
) -> set[str]:
    """The approval ids an approval revocation takes effect for, at the verifier time. Not-yet-effective ones contribute nothing."""
    try:
        _verify_checked(
            envelope, payload, APPROVAL_REVOCATION_PURPOSE, APPROVAL_REVOCATION_SCHEMA, trust, times
        )
    except AuthRefused as exc:
        raise AuthRefused(f"approval revocation: {exc}") from exc
    if payload.get("tenant_id") != tenant:
        raise AuthRefused("approval revocation: tenant_mismatch")
    if _time(payload.get("effective_at_utc")) > times.now:
        return set()
    ids = payload.get("revoked_approval_ids")
    if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids):
        raise AuthRefused("approval revocation: malformed id list")
    return set(ids)


def authorization_digest(
    envelope: Mapping[str, Any], payload: Mapping[str, Any]
) -> str:
    return hashlib.sha256(
        canonical_bytes({"envelope": dict(envelope), "payload": dict(payload)})
    ).hexdigest()


__all__ = [
    "Action",
    "AuthRefused",
    "KnownState",
    "Times",
    "args_binding",
    "authorization_digest",
    "build_approval",
    "build_authorization",
    "build_revocation",
    "revoked_ids",
    "verify_approval",
    "verify_authorization",
]
