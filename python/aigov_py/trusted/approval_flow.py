"""The approval and authorization lifecycle at Core, one object per party (Decisions A and B).

Each party holds only what it needs, and the constructors make that explicit:

- ``ApprovalChannel`` is the approver's side. It holds one approver's signing key and that approver's Core credential. It signs the
  approval artifact itself and obtains the identity assertion from the gateway. It never holds the gateway's key.
- ``Gateway`` is the identity gateway's port. The SDK calls ``assert_identity`` and receives an assertion; it has no signing key. The
  gateway implementation is supplied by the deployment (a service, or a test fixture that plays the service).
- ``Authorizer`` is the agent's side. It holds the agent's Core credential and asks Core for an authorization for an approved operation.
  It cannot sign anything.

The executor is separate (``executor.py``). It receives a bundle ``{envelope, payload, approval}`` and verifies it against the public
trust document. No party here holds the authorization signing seeds; Core does.

Core's refusals are raised as ``LifecycleRefused`` carrying Core's stable code. Core being unreachable is ``core_unavailable``.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Mapping, Protocol

from .. import authorization_hybrid as ah
from ..crypto_trust import load_trust, sign_envelope
from .core import CoreClient, _error

AUDIENCE = "aigov-core"


class LifecycleRefused(Exception):
    """Core refused a lifecycle request. ``code`` is Core's stable code, or ``core_unavailable``."""

    def __init__(self, code: str, message: str = "") -> None:
        super().__init__(f"{code}: {message}" if message else code)
        self.code = code


class Gateway(Protocol):
    """The identity gateway's port: asserts that a human, authenticated by the gateway, approves this exact operation."""

    def assert_identity(
        self, *, subject: str, tenant: str, tool: str, args_binding_hash: str, now: datetime
    ) -> dict[str, Any]: ...


@dataclass(frozen=True)
class ApproverKey:
    """One approver's hybrid signing key. Held by that approver's channel only."""

    ed25519_seed: bytes
    ml_dsa_65_seed: bytes
    signer_issuer_id: str


def _iso(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def _now() -> datetime:
    return datetime.now(UTC)


def _refusal(status: int, body: Any) -> LifecycleRefused:
    code, message = _error(body)
    return LifecycleRefused(code or f"http_{status}", message)


class ApprovalChannel:
    """The approver's side: sign an approval for one operation and submit it through the gateway."""

    def __init__(
        self,
        core: CoreClient,
        *,
        tenant: str,
        principal: str,
        subject: str,
        key: ApproverKey,
        gateway: Gateway,
        trust_document: Mapping[str, Any],
    ) -> None:
        self._core = core
        self._tenant = tenant
        self._principal = principal
        self._subject = subject
        self._key = key
        self._gateway = gateway
        self._trust = load_trust(dict(trust_document))

    def approve(
        self,
        *,
        approval_id: str,
        promotion_payload: Mapping[str, Any],
        tool: str,
        window: timedelta = timedelta(minutes=10),
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Approve one operation. Returns the approval artifact ``{envelope, payload}`` that Core recorded."""
        now = now or _now()
        binding = ah.args_binding(dict(promotion_payload))
        expires = now + window
        payload = ah.build_approval(
            approval_id, self._tenant, self._principal, tool, binding, _iso(now), _iso(expires)
        )
        envelope = sign_envelope(
            purpose="human_approval",
            issuer_id=self._key.signer_issuer_id,
            signer=self._principal,
            created_at_utc=_iso(now),
            expires_at_utc=_iso(expires),
            payload=payload,
            ed25519_seed=self._key.ed25519_seed,
            ml_dsa_65_seed=self._key.ml_dsa_65_seed,
            trust=self._trust,
            now=now,
        )
        assertion = self._gateway.assert_identity(
            subject=self._subject, tenant=self._tenant, tool=tool, args_binding_hash=binding, now=now
        )
        body = {
            "promotion_payload": dict(promotion_payload),
            "approval": {"envelope": envelope, "payload": payload},
            "identity_assertion": assertion,
        }
        status, answer = _post(self._core, "/v1/approvals", body)
        if status != 200 or not isinstance(answer, dict) or answer.get("ok") is not True:
            raise _refusal(status, answer)
        return {"envelope": envelope, "payload": payload}


class Authorizer:
    """The agent's side: ask Core for an authorization for an approved operation. Holds no signing key."""

    def __init__(self, core: CoreClient, *, run_id: str) -> None:
        self._core = core
        self._run_id = run_id

    def authorize(
        self, *, approval_id: str, promotion_payload: Mapping[str, Any], executor_audience: str
    ) -> dict[str, Any]:
        """Returns Core's authorization ``{envelope, payload}``. Raises ``LifecycleRefused`` with Core's code."""
        body = {
            "promotion_payload": dict(promotion_payload),
            "approval_id": approval_id,
            "run_id": self._run_id,
            "executor_audience": executor_audience,
        }
        status, answer = _post(self._core, "/v1/authorizations", body)
        if status != 200 or not isinstance(answer, dict) or answer.get("ok") is not True:
            raise _refusal(status, answer)
        return dict(answer["authorization"])


def bundle(authorization: Mapping[str, Any], approval: Mapping[str, Any]) -> dict[str, Any]:
    """The executor's input: the authorization with the approval it consumes."""
    return {
        "envelope": dict(authorization["envelope"]),
        "payload": dict(authorization["payload"]),
        "approval": {"envelope": dict(approval["envelope"]), "payload": dict(approval["payload"])},
    }


def _post(core: CoreClient, path: str, body: Any) -> tuple[int, Any]:
    try:
        return core.post(path, body)
    except OSError as exc:
        raise LifecycleRefused("core_unavailable", type(exc).__name__) from exc
