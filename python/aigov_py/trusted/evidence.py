"""Independent evidence checks for an exported run.

These checks need only the export, the authorization bundles, and the trust store. A reviewer can run them without Core's database or
keys. Each authorization is a hybrid bundle (``envelope``, ``payload``, ``approval``), verified by the reference verifier; the retired
format is refused.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from . import hybrid as _hybrid


def offline_evidence_checks(
    export: dict[str, Any],
    authorizations: list[dict[str, Any]],
    trust: Any,
    audience: str,
    run_id: str,
    tenant: str,
) -> list[dict[str, Any]]:
    """Checks that need only the export and the trust store: no access to Core's database or keys."""
    checks: list[dict[str, Any]] = []
    chain = export.get("evidence_hashes", {}).get("log_chain", [])
    continuous = all(
        chain[i]["prev_hash"] == chain[i - 1]["record_hash"]
        for i in range(1, len(chain))
    )
    checks.append(
        {
            "name": "log_chain_links_are_continuous",
            "ok": continuous,
            "detail": f"{len(chain)} records",
        }
    )
    recorded = {entry["event_id"]: entry["record_hash"] for entry in chain}
    consequential = {
        e.get("payload", {}).get("authorization", {}).get("payload", {}).get("authorization_id"): e
        for e in export.get("evidence_events", [])
        if e.get("event_type") == "consequential_tool_call"
    }
    for bundle in authorizations:
        payload = bundle.get("payload", {}) if isinstance(bundle, dict) else {}
        auth_id = payload.get("authorization_id", "")
        record = consequential.get(auth_id)
        # The operation is the one the committed record carries: its tool and arguments are what the authorization must bind.
        operation = record.get("payload", {}) if record is not None else {}
        try:
            if record is None:
                raise ValueError("no committed consequential record for this authorization")
            _hybrid.verify_bundle(
                bundle,
                trust=trust,
                now=datetime.now(UTC),
                tenant=tenant,
                run_id=run_id,
                historical=True,
                tool=operation.get("tool_name", ""),
                arguments=operation.get("arguments", {}),
                audience=audience,
            )
            sig_ok, sig_detail = True, "hybrid bundle verifies for this tenant, run and audience"
        except Exception as exc:  # noqa: BLE001 - report, do not raise, in an evidence check
            sig_ok, sig_detail = False, str(getattr(exc, "reason", exc))
        checks.append(
            {
                "name": f"authorization_signature {auth_id}",
                "ok": sig_ok,
                "detail": sig_detail,
            }
        )
        bound = auth_id in consequential
        checks.append(
            {
                "name": f"authorization_bound_to_ledger {auth_id}",
                "ok": bound,
                "detail": "a consequential_tool_call record in the export carries this authorization",
            }
        )
        checks.append(
            {
                "name": f"authorization_scope {auth_id}",
                "ok": payload.get("run_id") == run_id
                and payload.get("executor_audience") == audience,
                "detail": f"run and audience match ({audience})",
            }
        )
    receipts = [
        e
        for e in export.get("evidence_events", [])
        if e.get("event_type") == "execution_receipt"
    ]
    issued = {a.get("payload", {}).get("authorization_id") for a in authorizations}
    checks.append(
        {
            "name": "every_receipt_matches_an_issued_authorization",
            "ok": all(
                r["payload"].get("execution_authorization_id") in issued
                for r in receipts
            ),
            "detail": f"{len(receipts)} receipt(s)",
        }
    )
    checks.append(
        {
            "name": "one_receipt_per_authorization",
            "ok": len(
                {r["payload"].get("execution_authorization_id") for r in receipts}
            )
            == len(receipts),
            "detail": "no authorization has two receipts",
        }
    )
    return checks
