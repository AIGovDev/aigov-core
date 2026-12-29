"""Signed governance fixtures for end-to-end HTTP scenarios: signed policy bundles and a signed key registry anchored in PostgreSQL.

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

from _registry_world import World, write_secret_file
from aigov_py.policy_bundle_signing import sign_policy_bundle_ed25519
from aigov_py.trusted.registry_anchor import PostgresAnchor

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


class Registry:
    """A signed key registry whose head is anchored in PostgreSQL. Operations go through the registry's own signed requests."""

    def __init__(self, root: Path, db_url: str, registry_id: str) -> None:
        self.root = root
        self.db_url = db_url
        self.anchor = PostgresAnchor(db_url, registry_id)
        self.world = World(root / "source", registry_id=registry_id, anchor=self.anchor)
        self.world.install_operator("ops-admin", roles=("keyadmin", "revoker"))

    @property
    def trust_path(self) -> Path:
        return self.world.trust_path

    def seeds(self) -> dict[str, str]:
        return {kid: seed for kid, (seed, _pub) in self.world.keys.items()}

    def register_active(self, kid: str) -> None:
        self.world.register_active(kid, identity="ops-admin")

    def rotate(self, old: str, new: str) -> None:
        self.world.rotate(old, new, identity="ops-admin")

    def revoke(self, kid: str) -> None:
        self.world.revoke(kid, identity="ops-admin")

    def publish(self, host_dir: Path, kids: list[str]) -> dict[str, str]:
        """Copy the registry snapshot, its log, the trust file, and the seeds for `kids` to one host's directory.

        Returns the environment entries that point a Core at the copies. A host holds only the seeds it may use.
        """
        host_dir.mkdir(parents=True, exist_ok=True)
        for name in ("registry.json", "registry.json.events.jsonl"):
            shutil.copy(self.root / "source" / name, host_dir / name)
        shutil.copy(self.trust_path, host_dir / "trust.json")
        seeds = host_dir / "seeds"
        seeds.mkdir(exist_ok=True)
        os.chmod(seeds, 0o700)
        all_seeds = self.seeds()
        for kid in kids:
            write_secret_file(seeds / f"{kid}.seed", all_seeds[kid])
        return {
            "AIGOV_KEY_REGISTRY_PATH": str(host_dir / "registry.json"),
            "AIGOV_KEY_REGISTRY_TRUST_FILE": str(host_dir / "trust.json"),
            "AIGOV_KEY_REGISTRY_ANCHOR_URL": self.db_url,
            "AIGOV_EXECUTION_AUTH_SIGNING_SEEDS_DIR": str(seeds),
            # Registry mode and the single-seed mode are exclusive.
            "AIGOV_EXECUTION_AUTH_SIGNING_SEED_HEX": None,
            "AIGOV_EXECUTION_AUTH_KEY_ID": None,
        }


def prepare_successor(governance_registry: "Registry", kid: str) -> None:
    """Generate a successor key so that its seed can be distributed before it is registered."""
    governance_registry.world.new_key(kid)
