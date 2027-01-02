"""Signed policy-bundle fixtures for end-to-end HTTP scenarios. The signed key registry is retired (see docs/architecture/decision-a-cleanup-inventory.md).

Nothing here writes database rows directly. The registry is changed through the registry's own signed operations (the same code the
operator tool uses), and each Core instance receives its own copy of the registry, its own seed files, and its own policy bundle, as
an operator would distribute them. Hosts share only the database.
"""

from __future__ import annotations

import base64
import json
import os
import shutil
from pathlib import Path
from typing import Any

from nacl.signing import SigningKey

from aigov_py.policy_bundle_signing import sign_policy_bundle_ed25519

POLICY_ISSUER = "gov-policy-issuer"
APPROVER = "approver-a"


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def policy_document(version: str, *, approvers: tuple[str, ...] = (APPROVER,), policy_id: str = "gov-policy",
                    include_legacy_events: bool = False) -> dict[str, Any]:
    """A policy that admits the governed flow: discovery, approval by an allowlisted approver, and consequential calls."""
    document = {
        "schema": "aigov.policy.v1",
        "policy_id": policy_id,
        "version": version,
        "created_at_utc": "2026-11-01T00:00:00Z",
        "issuer": {"issuer_id": POLICY_ISSUER, "display_name": "Governance fixture issuer"},
        "selectors": {"tenants": ["*"], "environments": ["*"]},
        "inherits": [],
        "ingest_rules": {
            "unknown_event_types": {"behavior": "reject"},
            "event_types": {
                "ai_discovery_reported": {
                    "schema": {"required_types": {"openai": "boolean"}, "required_nonempty_strings": []},
                    "gates": [],
                },
                "human_approved": {
                    "schema": {"required_types": {}, "required_nonempty_strings": ["approver", "decision"]},
                    "gates": [{
                        "type": "requires_approver_allowlist",
                        "field": "approver",
                        "allowlist": list(approvers),
                        "code": "approver_not_allowlisted",
                        "message_prefix": "policy_violation: human_approved approver",
                    }],
                },
                "consequential_tool_call": {
                    "schema": {
                        "required_types": {},
                        "required_nonempty_strings": ["tool_name", "tool_call_id", "approval_event_id", "args_binding_hash"],
                    },
                    "gates": [],
                },
            },
        },
        "verdict_rules": {"required_evidence_codes": [], "invalid_conditions": []},
        "signatures": [],
    }


    if include_legacy_events:
        # Only the legacy E2E fixture opts in. Production policy and the default
        # governance fixture continue to reject unknown event types.
        rules = document["ingest_rules"]["event_types"]
        rules["data_registered"] = {
            "schema": {"required_types": {}, "required_nonempty_strings": [
                "ai_system_id", "dataset_id", "dataset", "dataset_fingerprint",
                "dataset_governance_id", "dataset_governance_commitment", "dataset_version",
                "source", "intended_use", "limitations", "quality_summary", "governance_status",
            ]},
            "gates": [],
        }
        rules["model_trained"] = {
            "schema": {"required_types": {}, "required_nonempty_strings": [
                "ai_system_id", "dataset_id", "model_version_id",
            ]},
            "gates": [{"type": "requires_event_type", "event_type": "data_registered",
                       "code": "missing_data_registered",
                       "message": "model_trained requires prior data_registered for the same run_id"}],
        }
    return document


class PolicyIssuer:
    """The key that signs policy bundles. Its public key is the only trust the hosts get."""

    def __init__(self) -> None:
        key = SigningKey.generate()
        self.seed_b64 = _b64(bytes(key))
        self.public_b64 = _b64(bytes(key.verify_key))

    def trust_env(self) -> str:
        return json.dumps([{"issuer_id": POLICY_ISSUER, "pubkeys_base64": [self.public_b64]}])

    def bundle(self, path: Path, version: str, *, approvers: tuple[str, ...] = (APPROVER,), created: str = "2026-11-01T00:00:00Z",
               expires: str | None = "2999-01-01T00:00:00Z", include_legacy_events: bool = False) -> Path:
        src = path.with_suffix(".unsigned.json")
        src.write_text(json.dumps(policy_document(version, approvers=approvers, include_legacy_events=include_legacy_events), indent=2), encoding="utf-8")
        sign_policy_bundle_ed25519(src, out_path=path, issuer_id=POLICY_ISSUER, signer="gov-ci", private_key_base64=self.seed_b64,
                                   created_at_utc=created, expires_at_utc=expires)
        src.unlink()
        return path
