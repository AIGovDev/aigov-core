"""Explicit legacy-to-v2 trust migration: nothing inferred, nothing silently accepted."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from aigov_py.hybrid_export import public_keys
from aigov_py.trust_migration import MigrationError, _main, migrate_trust

from aigov_py import crypto_trust as ct

ED = bytes(range(32))
ML = bytes(reversed(range(32)))
ED2 = bytes(range(1, 33))
ML2 = bytes(reversed(range(1, 33)))
ISSUER = "legacy-issuer"


def _pair(ed_seed: bytes, ml_seed: bytes, **extra) -> dict:
    ed_pub, ml_pub = public_keys(ed_seed, ml_seed)
    return {
        "ed25519_public_key_base64": ed_pub,
        "ml_dsa_65_public_key_base64": ml_pub,
        **extra,
    }


def _legacy(*seeds: bytes) -> list[dict]:
    return [
        {"issuer_id": ISSUER, "pubkeys_base64": [public_keys(s, s)[0] for s in seeds]}
    ]


def _mapping(*pairs: dict) -> dict:
    return {ISSUER: list(pairs)}


def test_migration_produces_a_strict_v2_file_with_explicit_purposes() -> None:
    doc = migrate_trust(
        _legacy(ED),
        _mapping(_pair(ED, ML)),
        purposes=["policy_bundle"],
        tenants=["*"],
        active_from_utc="2026-01-01T00:00:00Z",
    )
    trust = ct.load_trust(doc)  # the strict loader accepts it
    key = doc["issuers"][0]["keys"][0]
    assert key["purposes"] == ["policy_bundle"]
    assert key["profile"] == "hybrid-v1"
    assert ISSUER in trust.issuers


def test_retirement_and_revocation_are_carried_over_only_when_named() -> None:
    doc = migrate_trust(
        _legacy(ED),
        _mapping(
            _pair(
                ED,
                ML,
                active_until_utc="2026-06-01T00:00:00Z",
                revoked_at_utc="2026-07-01T00:00:00Z",
            )
        ),
        purposes=["policy_bundle"],
        tenants=["*"],
        active_from_utc="2026-01-01T00:00:00Z",
    )
    key = doc["issuers"][0]["keys"][0]
    assert key["active_until_utc"] == "2026-06-01T00:00:00Z"
    assert key["revoked_at_utc"] == "2026-07-01T00:00:00Z"


@pytest.mark.parametrize(
    "purposes", [[], ["policy_bundle", "policy_bundle"], ["casual"]]
)
def test_refuses_missing_repeated_or_unknown_purposes(purposes) -> None:
    with pytest.raises(MigrationError):
        migrate_trust(
            _legacy(ED),
            _mapping(_pair(ED, ML)),
            purposes=purposes,
            tenants=["*"],
            active_from_utc="2026-01-01T00:00:00Z",
        )


def test_refuses_a_legacy_key_without_an_ml_dsa_mapping() -> None:
    with pytest.raises(
        MigrationError, match="no ML-DSA-65 mapping|without an ML-DSA-65 mapping"
    ):
        migrate_trust(
            _legacy(ED, ED2),
            _mapping(_pair(ED, ML)),
            purposes=["policy_bundle"],
            tenants=["*"],
            active_from_utc="2026-01-01T00:00:00Z",
        )


def test_refuses_an_orphaned_mapping_that_would_swap_a_key() -> None:
    with pytest.raises(
        MigrationError, match="pairs a key the legacy file does not list"
    ):
        migrate_trust(
            _legacy(ED),
            _mapping(_pair(ED, ML), _pair(ED2, ML2)),
            purposes=["policy_bundle"],
            tenants=["*"],
            active_from_utc="2026-01-01T00:00:00Z",
        )


def test_refuses_an_issuer_the_legacy_file_does_not_list() -> None:
    with pytest.raises(MigrationError, match="names issuers"):
        migrate_trust(
            _legacy(ED),
            {ISSUER: [_pair(ED, ML)], "someone-else": [_pair(ED2, ML2)]},
            purposes=["policy_bundle"],
            tenants=["*"],
            active_from_utc="2026-01-01T00:00:00Z",
        )


def test_refuses_a_non_canonical_activation_time() -> None:
    with pytest.raises(MigrationError):
        migrate_trust(
            _legacy(ED),
            _mapping(_pair(ED, ML)),
            purposes=["policy_bundle"],
            tenants=["*"],
            active_from_utc="2026-01-01",
        )


def test_a_legacy_file_is_never_read_as_v2() -> None:
    with pytest.raises(ct.CryptoTrustError):
        ct.load_trust(_legacy(ED))  # a list is not a v2 document


def test_cli_refuses_to_overwrite_an_existing_output(tmp_path: Path) -> None:
    legacy = tmp_path / "legacy.json"
    mapping = tmp_path / "map.json"
    out = tmp_path / "trust.json"
    legacy.write_text(json.dumps(_legacy(ED)), encoding="utf-8")
    mapping.write_text(json.dumps(_mapping(_pair(ED, ML))), encoding="utf-8")
    args = [
        "--legacy",
        str(legacy),
        "--mapping",
        str(mapping),
        "--purposes",
        "policy_bundle",
        "--tenants",
        "*",
        "--active-from",
        "2026-01-01T00:00:00Z",
        "--out",
        str(out),
    ]
    assert _main(args) == 0
    assert ct.load_trust(json.loads(out.read_text(encoding="utf-8")))
    assert _main(args) == 1  # second run: the file exists and is kept


def test_cli_writes_nothing_when_refused(tmp_path: Path) -> None:
    legacy = tmp_path / "legacy.json"
    mapping = tmp_path / "map.json"
    out = tmp_path / "trust.json"
    legacy.write_text(json.dumps(_legacy(ED)), encoding="utf-8")
    mapping.write_text(json.dumps({}), encoding="utf-8")
    code = _main(
        [
            "--legacy",
            str(legacy),
            "--mapping",
            str(mapping),
            "--purposes",
            "policy_bundle",
            "--tenants",
            "*",
            "--active-from",
            "2026-01-01T00:00:00Z",
            "--out",
            str(out),
        ]
    )
    assert code == 1
    assert not out.exists()


def test_migration_writes_a_tenant_bound_v3_file() -> None:
    doc = migrate_trust(
        _legacy(ED),
        _mapping(_pair(ED, ML)),
        purposes=["policy_bundle"],
        tenants=["tenant-a"],
        active_from_utc="2026-01-01T00:00:00Z",
    )
    assert doc["schema"] == "aigov.crypto_trust.v3"
    assert doc["issuers"][0]["keys"][0]["tenants"] == ["tenant-a"]
    ct.load_trust(doc)


@pytest.mark.parametrize(
    "tenants", [[], ["*", "tenant-a"], ["tenant-a", "tenant-a"], ["bad tenant"]]
)
def test_refuses_missing_ambiguous_or_repeated_tenants(tenants) -> None:
    with pytest.raises(MigrationError):
        migrate_trust(
            _legacy(ED),
            _mapping(_pair(ED, ML)),
            purposes=["policy_bundle"],
            tenants=tenants,
            active_from_utc="2026-01-01T00:00:00Z",
        )
