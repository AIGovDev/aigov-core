"""Explicit migration of a legacy trust file to a purpose-scoped Cryptographic Trust Layer trust file (v2).

A legacy file (`AIGOV_POLICY_TRUST_ED25519_JSON`) lists Ed25519 keys only and grants them every purpose. The v2 format
needs an ML-DSA-65 key for each Ed25519 key, explicit purposes, and an explicit activation time. Nothing here is
inferred:

- the operator supplies a mapping that pairs each legacy Ed25519 key with its ML-DSA-65 public key;
- the operator names the purposes and the activation time for every migrated key;
- a legacy key with no mapping is refused, and a mapping entry for a key the legacy file does not list is refused
  (an orphaned pairing could swap a key);
- a legacy file is never read as v2 (`aigov.crypto_trust.v2` is required); the output is validated by the strict loader.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any

from aigov_py import crypto_trust as ct


class MigrationError(ValueError):
    pass


def _canonical_utc(value: str, label: str) -> str:
    if not isinstance(value, str) or not ct._TIMESTAMP.fullmatch(value):
        raise MigrationError(f"{label} must be canonical UTC 'YYYY-MM-DDTHH:MM:SSZ'")
    return value


def migrate_trust(
    legacy: list[dict[str, Any]],
    mapping: dict[str, list[dict[str, Any]]],
    *,
    purposes: list[str],
    tenants: list[str],
    active_from_utc: str,
) -> dict[str, Any]:
    """Return a v3 (tenant-bound) trust document for the legacy keys, or raise MigrationError. Nothing is inferred.
    The tenants must be named explicitly; a legacy key is never granted every tenant by default."""
    if not purposes:
        raise MigrationError("at least one purpose must be named explicitly")
    if not tenants:
        raise MigrationError(
            "at least one tenant must be named explicitly (use * to name every tenant)"
        )
    try:
        bound = list(ct._parse_tenants(list(tenants)))
    except ct.CryptoTrustError as exc:
        raise MigrationError(f"tenants refused: {exc}") from exc
    if len(set(purposes)) != len(purposes):
        raise MigrationError("purposes must not repeat")
    for purpose in purposes:
        if purpose not in ct.REGISTRY["purposes"]:
            raise MigrationError(f"unknown purpose {purpose!r}")
    _canonical_utc(active_from_utc, "active_from_utc")

    if not isinstance(legacy, list):
        raise MigrationError("legacy trust must be a list of issuers")
    legacy_keys: dict[str, set[str]] = {}
    for entry in legacy:
        if not isinstance(entry, dict) or set(entry) != {"issuer_id", "pubkeys_base64"}:
            raise MigrationError(
                "legacy issuer entries must have exactly issuer_id and pubkeys_base64"
            )
        issuer_id = entry["issuer_id"]
        if not isinstance(issuer_id, str) or not issuer_id.strip():
            raise MigrationError("legacy issuer_id must be a non-empty string")
        keys = entry["pubkeys_base64"]
        if not isinstance(keys, list) or not keys:
            raise MigrationError(f"legacy issuer {issuer_id!r} lists no keys")
        legacy_keys.setdefault(issuer_id, set()).update(keys)

    unknown_issuers = set(mapping) - set(legacy_keys)
    if unknown_issuers:
        raise MigrationError(
            f"mapping names issuers the legacy file does not list: {sorted(unknown_issuers)}"
        )

    issuers_out: list[dict[str, Any]] = []
    for issuer_id in sorted(legacy_keys):
        pairs = mapping.get(issuer_id)
        if pairs is None:
            raise MigrationError(
                f"legacy issuer {issuer_id!r} has no mapping; migration refuses to guess"
            )
        mapped_ed = {}
        for pair in pairs:
            if (
                not isinstance(pair, dict)
                or "ed25519_public_key_base64" not in pair
                or "ml_dsa_65_public_key_base64" not in pair
            ):
                raise MigrationError(
                    "each mapping entry needs ed25519_public_key_base64 and ml_dsa_65_public_key_base64"
                )
            ed = pair["ed25519_public_key_base64"]
            if ed in mapped_ed:
                raise MigrationError("a legacy key is mapped twice")
            mapped_ed[ed] = pair
        orphans = set(mapped_ed) - legacy_keys[issuer_id]
        if orphans:
            raise MigrationError(
                f"mapping pairs a key the legacy file does not list for {issuer_id!r}"
            )
        missing = legacy_keys[issuer_id] - set(mapped_ed)
        if missing:
            raise MigrationError(
                f"legacy keys without an ML-DSA-65 mapping for {issuer_id!r}: {len(missing)}"
            )
        keys_out = []
        for ed in sorted(mapped_ed):
            pair = mapped_ed[ed]
            keys_out.append(
                {
                    "profile": "hybrid-v1",
                    "ed25519_public_key_base64": ed,
                    "ml_dsa_65_public_key_base64": pair["ml_dsa_65_public_key_base64"],
                    "purposes": list(purposes),
                    "tenants": bound,
                    "active_from_utc": active_from_utc,
                    "active_until_utc": pair.get("active_until_utc"),
                    "revoked_at_utc": pair.get("revoked_at_utc"),
                }
            )
        issuers_out.append({"issuer_id": issuer_id, "keys": keys_out})

    doc = {"schema": ct.SCHEMA_TRUST_V3, "issuers": issuers_out}
    ct.load_trust(
        doc
    )  # the strict loader is the final check; a failure here is a bug, so it is not hidden
    return doc


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--legacy", required=True)
    parser.add_argument("--mapping", required=True)
    parser.add_argument("--purposes", required=True, help="comma-separated, explicit")
    parser.add_argument(
        "--tenants",
        required=True,
        help="comma-separated tenants, explicit; * names every tenant",
    )
    parser.add_argument(
        "--active-from", required=True, help="canonical UTC, e.g. 2026-01-01T00:00:00Z"
    )
    parser.add_argument(
        "--out", required=True, help="new file; an existing file is never overwritten"
    )
    args = parser.parse_args(argv)
    try:
        with open(args.legacy, encoding="utf-8") as fh:
            legacy = json.load(fh)
        with open(args.mapping, encoding="utf-8") as fh:
            mapping = json.load(fh)
        doc = migrate_trust(
            legacy,
            mapping,
            purposes=[p.strip() for p in args.purposes.split(",") if p.strip()],
            tenants=[t.strip() for t in args.tenants.split(",") if t.strip()],
            active_from_utc=args.active_from,
        )
        fd = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, indent=2)
            fh.write("\n")
    except (MigrationError, ct.CryptoTrustError, OSError, ValueError) as exc:
        print(f"migration refused: {exc}", file=sys.stderr)
        return 1
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
