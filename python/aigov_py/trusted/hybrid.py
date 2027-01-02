"""The trusted executor's verification of a hybrid authorization (Core's contract v2), and the operation it binds.

An executor accepts one bundle only: ``{"envelope", "payload", "approval": {"envelope", "payload"}}``. The authorization and the approval
are both hybrid-signed (Ed25519 and ML-DSA-65) under the purposes ``execution_authorization`` and ``human_approval``, verified against the
trust store the executor is given. The reference verifier (``aigov_py.authorization_hybrid``) performs the checks; this module adds the
executor's own: the run, the tenant bound by the executor's configuration (never taken from the payload), and the retired format refusal.

Stable refusal codes are the lowercase reasons below, the executor's terminology. The contract's uppercase code for the same condition is
given beside each (``DOWNGRADE_REFUSED`` is ``downgrade_refused``); see docs/architecture/approval-authority-http-contract.md.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Mapping

from aigov_py import authorization_hybrid as ah
from aigov_py.canonical_json import canonical_bytes  # noqa: F401  (re-exported for callers that bind by canonical form)
from aigov_py.trusted.authorization import Refused

# The Ed25519-only format of the retired authorization. It is refused, never accepted (DOWNGRADE_REFUSED).
RETIRED_SCHEMAS = frozenset({"aigov.execution_authorization.v1"})


def operation_payload(tool: str, arguments: Mapping[str, Any]) -> dict[str, Any]:
    """The operation's arguments as Core binds them: the payload itself, not a wrapper.

    Core issues an authorization for ``model_promoted`` with ``args_binding(promotion_payload)``. The approval, the authorization and
    the committed record all bind this payload. ``tool`` is the authorized tool; it is not part of the digest.
    """
    del tool  # the tool is bound by the authorization's tool_name, checked separately
    return dict(arguments)


def operation_binding(tool: str, arguments: Mapping[str, Any]) -> str:
    """The argument binding of the operation: the hash Core computes over the payload (excluding its authorization and approval)."""
    return ah.args_binding(operation_payload(tool, arguments))  # Core's binding: the digest of the payload itself


def verify_bundle(
    bundle: Any,
    *,
    trust: Any,
    now: datetime,
    tenant: str,
    run_id: str,
    tool: str,
    arguments: Mapping[str, Any],
    audience: str,
    revoked: frozenset[str] = frozenset(),
    consumed: frozenset[str] = frozenset(),
    revoked_approvals: frozenset[str] = frozenset(),
    historical: bool = False,
) -> dict[str, Any]:
    """Verify a bundle. The key window is evaluated at ``now``: a key revoked by ``now`` refuses the bundle, whenever it was signed.
    ``historical=True`` (evidence review) evaluates each key at the time its envelope was created instead.
    """
    """Verify a hybrid authorization bundle for one operation. Returns the authorization payload, or raises ``Refused``."""
    if not isinstance(bundle, Mapping):
        raise Refused("authorization_format_required")
    if "envelope" not in bundle or "payload" not in bundle:
        # Any other shape, including the retired Ed25519 format, is refused by name: no downgrade.
        payload = bundle.get("payload") if isinstance(bundle.get("payload"), Mapping) else {}
        if payload.get("schema") in RETIRED_SCHEMAS or "signature" in bundle:
            raise Refused("downgrade_refused")
        raise Refused("authorization_format_required")
    payload = bundle["payload"]
    if payload.get("schema") in RETIRED_SCHEMAS:
        raise Refused("downgrade_refused")
    approval = bundle.get("approval")
    if not isinstance(approval, Mapping) or "envelope" not in approval or "payload" not in approval:
        raise Refused("approval_required")
    if payload.get("run_id") != run_id:
        raise Refused("authorization_run_mismatch")
    action = ah.Action(
        tenant=tenant,
        tool_name=tool,
        args_binding_hash=operation_binding(tool, arguments),
        executor_audience=audience,
    )
    state = ah.KnownState(revoked=set(revoked), consumed=set(consumed), revoked_approvals=set(revoked_approvals))
    times = ah.Times(now=now, key_time=None if historical else now)
    try:
        ah.verify_authorization(
            bundle["envelope"],
            payload,
            approval["envelope"],
            approval["payload"],
            trust,
            times,
            action,
            state,
        )
    except ah.AuthRefused as exc:
        raise Refused(str(exc)) from exc
    return dict(payload)
