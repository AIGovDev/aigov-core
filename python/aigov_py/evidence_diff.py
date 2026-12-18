"""Offline diff of authenticated subject, policy and decision fields."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from aigov_py.audit_export_signing import (
    load_trust_from_env_json,
    verify_signed_audit_export,
)


def _strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, element in pairs:
        if key in value:
            raise ValueError("ambiguous JSON")
        value[key] = element
    return value


def _reject_json_constant(_: str) -> Any:
    raise ValueError("invalid JSON numeric constant")


def _parse(raw: str) -> Any:
    return json.loads(raw, object_pairs_hook=_strict_object, parse_constant=_reject_json_constant)


def diff_signed_exports(
    before_path: Path, after_path: Path, *, trust_json: str
) -> dict[str, dict[str, str]]:
    """Only return differences after accepting both whole-document signatures."""
    try:
        trust = list(load_trust_from_env_json(json.dumps(_parse(trust_json))))
        if not trust:
            raise ValueError("empty trust")
    except (ValueError, KeyError, TypeError, RecursionError, AttributeError) as exc:
        raise ValueError("invalid external trust configuration") from exc

    def verified_fields(path: Path, side: str) -> dict[str, str]:
        try:
            doc = _parse(path.read_text(encoding="utf-8"))
            if not isinstance(doc, dict):
                raise ValueError("export must be an object")
            signatures = doc.get("signatures")
            if (
                not isinstance(signatures, list)
                or not signatures
                or any(
                    not isinstance(sig, dict)
                    or type(sig.get("payload_version")) is not int
                    or sig["payload_version"] not in (2, 3)
                    for sig in signatures
                )
            ):
                raise ValueError("expected document-bound signatures")
            payload = verify_signed_audit_export(doc, trust=trust)
        except (ValueError, OSError, TypeError, AttributeError, RecursionError) as exc:
            # Do not echo file contents, paths, or exception messages sourced
            # from an untrusted export in CI logs.
            raise ValueError(f"{side} export could not be verified") from exc
        return {
            "run_id": payload.run_id,
            "policy_version": payload.policy_version,
            "decision_verdict": payload.decision_verdict,
        }

    before = verified_fields(before_path, "before")
    after = verified_fields(after_path, "after")
    return {
        field: {"before": value, "after": after[field]}
        for field, value in before.items()
        if value != after[field]
    }
