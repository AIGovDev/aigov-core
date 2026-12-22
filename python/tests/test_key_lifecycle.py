"""Key lifecycle tooling: generation never prints a seed; every write is atomic and refused on rollback or edit."""

from __future__ import annotations

import base64
import json
import os
import stat
from pathlib import Path

import pytest
from aigov_py.hybrid_export import public_keys

from aigov_py import crypto_trust as ct
from aigov_py import key_lifecycle as kl

ISSUER = "lifecycle-issuer"
ED_A, ML_A = bytes(range(32)), bytes(reversed(range(32)))
ED_B, ML_B = bytes(range(1, 33)), bytes(reversed(range(1, 33)))


def _registry(path: Path, keys: list[dict]) -> None:
    doc = {
        "schema": ct.SCHEMA_TRUST_V3,
        "issuers": [{"issuer_id": ISSUER, "keys": keys}],
    }
    ct.load_trust(doc)
    path.write_text(json.dumps(doc), encoding="utf-8")


def _key(ed_seed: bytes, ml_seed: bytes, **over) -> dict:
    ed, ml = public_keys(ed_seed, ml_seed)
    base = {
        "profile": "hybrid-v1",
        "ed25519_public_key_base64": ed,
        "ml_dsa_65_public_key_base64": ml,
        "purposes": ["policy_bundle"],
        "tenants": ["*"],
        "active_from_utc": "2026-01-01T00:00:00Z",
        "active_until_utc": None,
        "revoked_at_utc": None,
    }
    base.update(over)
    return base


def _pubs(seed_ed: bytes, seed_ml: bytes) -> tuple[str, str]:
    return public_keys(seed_ed, seed_ml)


@pytest.fixture
def registry(tmp_path: Path) -> Path:
    path = tmp_path / "trust.json"
    _registry(path, [_key(ED_A, ML_A)])
    return path


def test_generate_writes_private_seeds_with_owner_only_mode_and_prints_no_seed(
    tmp_path: Path, capsys
) -> None:
    result = kl.generate(tmp_path / "keys")
    printed = capsys.readouterr().out
    assert not {
        k for k in result if k.endswith("seed")
    }  # seed files are paths, never seed material
    for name in ("ed25519.seed", "ml_dsa_65.seed"):
        path = tmp_path / "keys" / name
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        seed = path.read_bytes()
        assert len(seed) == 32
        assert base64.b64encode(seed).decode() not in printed
        assert base64.b64encode(seed).decode() not in json.dumps(result)
    ed, ml = public_keys(
        (tmp_path / "keys" / "ed25519.seed").read_bytes(),
        (tmp_path / "keys" / "ml_dsa_65.seed").read_bytes(),
    )
    assert (
        result["ed25519_public_key_base64"] == ed
        and result["ml_dsa_65_public_key_base64"] == ml
    )


def test_generate_never_overwrites_an_existing_seed(tmp_path: Path) -> None:
    kl.generate(tmp_path / "keys")
    with pytest.raises(FileExistsError):
        kl.generate(tmp_path / "keys")


def test_register_adds_a_key_and_writes_state(registry: Path) -> None:
    ed, ml = _pubs(ED_B, ML_B)
    kl.register(
        registry,
        issuer=ISSUER,
        ed_pub=ed,
        ml_pub=ml,
        purposes=["policy_bundle"],
        tenants=["tenant-a"],
        active_from="2026-06-01T00:00:00Z",
    )
    doc = json.loads(registry.read_text())
    assert len(doc["issuers"][0]["keys"]) == 2
    assert Path(str(registry) + ".state.json").exists()
    ct.load_trust(doc)


def test_a_key_is_registered_once(registry: Path) -> None:
    ed, ml = _pubs(ED_A, ML_A)
    with pytest.raises(kl.LifecycleError, match="already listed"):
        kl.register(
            registry,
            issuer=ISSUER,
            ed_pub=ed,
            ml_pub=ml,
            purposes=["policy_bundle"],
            tenants=["*"],
            active_from="2026-06-01T00:00:00Z",
        )


def test_rotation_ends_the_old_key_and_starts_the_new_one_at_the_same_instant(
    registry: Path,
) -> None:
    old_ed, _ = _pubs(ED_A, ML_A)
    new_ed, new_ml = _pubs(ED_B, ML_B)
    kl.rotate(
        registry,
        issuer=ISSUER,
        old_ed_pub=old_ed,
        new_ed_pub=new_ed,
        new_ml_pub=new_ml,
        cutover="2026-06-01T00:00:00Z",
    )
    keys = json.loads(registry.read_text())["issuers"][0]["keys"]
    old = next(k for k in keys if k["ed25519_public_key_base64"] == old_ed)
    new = next(k for k in keys if k["ed25519_public_key_base64"] == new_ed)
    assert old["active_until_utc"] == "2026-06-01T00:00:00Z"
    assert new["active_from_utc"] == "2026-06-01T00:00:00Z"
    assert new["tenants"] == old["tenants"] and new["purposes"] == old["purposes"]


def test_rotation_refuses_a_cutover_before_the_old_key_was_active(
    registry: Path,
) -> None:
    old_ed, _ = _pubs(ED_A, ML_A)
    new_ed, new_ml = _pubs(ED_B, ML_B)
    with pytest.raises(kl.LifecycleError, match="after the old key became active"):
        kl.rotate(
            registry,
            issuer=ISSUER,
            old_ed_pub=old_ed,
            new_ed_pub=new_ed,
            new_ml_pub=new_ml,
            cutover="2025-01-01T00:00:00Z",
        )


def test_revocation_is_final(registry: Path) -> None:
    ed, _ = _pubs(ED_A, ML_A)
    kl.revoke(registry, issuer=ISSUER, ed_pub=ed, revoked_at="2026-07-01T00:00:00Z")
    with pytest.raises(kl.LifecycleError, match="already revoked"):
        kl.revoke(registry, issuer=ISSUER, ed_pub=ed, revoked_at="2026-08-01T00:00:00Z")
    key = json.loads(registry.read_text())["issuers"][0]["keys"][0]
    assert key["revoked_at_utc"] == "2026-07-01T00:00:00Z"


def test_a_rolled_back_registry_is_refused(registry: Path) -> None:
    older = registry.read_text()  # the registry before any change
    ed, _ = _pubs(ED_A, ML_A)
    kl.revoke(registry, issuer=ISSUER, ed_pub=ed, revoked_at="2026-07-01T00:00:00Z")
    registry.write_text(older, encoding="utf-8")  # swap the older copy back in
    with pytest.raises(kl.LifecycleError, match="rolled back|edited outside"):
        kl.revoke(registry, issuer=ISSUER, ed_pub=ed, revoked_at="2026-07-02T00:00:00Z")


def test_an_out_of_band_edit_is_detected(registry: Path) -> None:
    ed, ml = _pubs(ED_B, ML_B)
    kl.register(
        registry,
        issuer=ISSUER,
        ed_pub=ed,
        ml_pub=ml,
        purposes=["policy_bundle"],
        tenants=["*"],
        active_from="2026-06-01T00:00:00Z",
    )
    doc = json.loads(registry.read_text())
    doc["issuers"][0]["keys"][0]["purposes"] = [
        "audit_export"
    ]  # a real edit made outside the tool
    registry.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(kl.LifecycleError, match="edited outside"):
        kl.register(
            registry,
            issuer=ISSUER,
            ed_pub=_pubs(bytes([7]) * 32, bytes([8]) * 32)[0],
            ml_pub=_pubs(bytes([7]) * 32, bytes([8]) * 32)[1],
            purposes=["policy_bundle"],
            tenants=["*"],
            active_from="2026-06-01T00:00:00Z",
        )


def test_a_failed_write_leaves_the_registry_unchanged(
    registry: Path, monkeypatch
) -> None:
    before = registry.read_text()
    ed, ml = _pubs(ED_B, ML_B)

    def boom(src, dst):
        raise OSError("simulated crash before the rename")

    monkeypatch.setattr(os, "replace", boom)
    with pytest.raises(OSError):
        kl.register(
            registry,
            issuer=ISSUER,
            ed_pub=ed,
            ml_pub=ml,
            purposes=["policy_bundle"],
            tenants=["*"],
            active_from="2026-06-01T00:00:00Z",
        )
    assert registry.read_text() == before
    assert not list(registry.parent.glob("*.tmp")), "no temp file is left behind"


def test_an_unloadable_registry_is_never_edited(tmp_path: Path) -> None:
    path = tmp_path / "trust.json"
    path.write_text(
        json.dumps({"schema": "aigov.crypto_trust.v2", "issuers": []}) + "x",
        encoding="utf-8",
    )
    with pytest.raises((kl.LifecycleError, ValueError, ct.CryptoTrustError)):
        kl.revoke(
            path,
            issuer=ISSUER,
            ed_pub=_pubs(ED_A, ML_A)[0],
            revoked_at="2026-07-01T00:00:00Z",
        )


def test_cli_reports_refusals_with_a_nonzero_status(registry: Path, capsys) -> None:
    ed, _ = _pubs(ED_A, ML_A)
    code = kl._main(
        [
            "revoke",
            "--registry",
            str(registry),
            "--issuer",
            ISSUER,
            "--ed25519-public",
            ed,
            "--revoked-at",
            "2026-07-01T00:00:00Z",
        ]
    )
    assert code == 0
    code = kl._main(
        [
            "revoke",
            "--registry",
            str(registry),
            "--issuer",
            ISSUER,
            "--ed25519-public",
            ed,
            "--revoked-at",
            "2026-07-01T00:00:00Z",
        ]
    )
    assert code == 1
    assert "refused" in capsys.readouterr().err


def _crash_on_replace(monkeypatch, n: int) -> None:
    """Fail the n-th atomic rename of the next operation, simulating a crash at that step."""
    real = os.replace
    calls = {"n": 0}

    def flaky(src, dst):
        calls["n"] += 1
        if calls["n"] == n:
            raise OSError("simulated crash")
        return real(src, dst)

    monkeypatch.setattr(os, "replace", flaky)


def test_a_concurrent_operation_is_refused_while_the_registry_is_locked(
    registry: Path,
) -> None:
    import fcntl

    ed, ml = _pubs(ED_B, ML_B)
    lock = registry.with_name(registry.name + ".lock")
    fd = os.open(lock, os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        with pytest.raises(kl.LifecycleError, match="locked by another operation"):
            kl.register(
                registry,
                issuer=ISSUER,
                ed_pub=ed,
                ml_pub=ml,
                purposes=["policy_bundle"],
                tenants=["*"],
                active_from="2026-06-01T00:00:00Z",
            )
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)
    assert (
        len(json.loads(registry.read_text())["issuers"][0]["keys"]) == 1
    )  # the refused write changed nothing


def test_a_crash_before_the_registry_write_leaves_the_change_undone_and_retryable(
    registry: Path, monkeypatch
) -> None:
    ed, ml = _pubs(ED_B, ML_B)
    before = registry.read_text()
    _crash_on_replace(monkeypatch, 2)  # intent written, registry write crashes
    with pytest.raises(OSError):
        kl.register(
            registry,
            issuer=ISSUER,
            ed_pub=ed,
            ml_pub=ml,
            purposes=["policy_bundle"],
            tenants=["*"],
            active_from="2026-06-01T00:00:00Z",
        )
    monkeypatch.undo()
    assert registry.read_text() == before  # the registry is unchanged
    kl.register(
        registry,
        issuer=ISSUER,
        ed_pub=ed,
        ml_pub=ml,
        purposes=["policy_bundle"],
        tenants=["*"],
        active_from="2026-06-01T00:00:00Z",
    )  # recovery: the pending intent is resolved and the retry succeeds
    assert len(json.loads(registry.read_text())["issuers"][0]["keys"]) == 2


def test_a_crash_after_the_registry_write_is_committed_on_the_next_operation(
    registry: Path, monkeypatch
) -> None:
    ed, ml = _pubs(ED_B, ML_B)
    _crash_on_replace(monkeypatch, 3)  # intent and registry written, commit crashes
    with pytest.raises(OSError):
        kl.register(
            registry,
            issuer=ISSUER,
            ed_pub=ed,
            ml_pub=ml,
            purposes=["policy_bundle"],
            tenants=["*"],
            active_from="2026-06-01T00:00:00Z",
        )
    monkeypatch.undo()
    # The registry holds the intended change; the next load accepts it as committed, and the serial keeps counting.
    kl.revoke(
        registry,
        issuer=ISSUER,
        ed_pub=_pubs(ED_A, ML_A)[0],
        revoked_at="2026-07-01T00:00:00Z",
    )
    state = json.loads(Path(str(registry) + ".state.json").read_text())
    assert "pending" not in state
    assert (
        state["serial"] == 2
    )  # the intended register (recovered as serial 1), then the revocation (serial 2)


def test_a_registry_matching_neither_the_committed_nor_the_pending_state_is_refused(
    registry: Path, monkeypatch
) -> None:
    ed, ml = _pubs(ED_B, ML_B)
    _crash_on_replace(monkeypatch, 2)
    with pytest.raises(OSError):
        kl.register(
            registry,
            issuer=ISSUER,
            ed_pub=ed,
            ml_pub=ml,
            purposes=["policy_bundle"],
            tenants=["*"],
            active_from="2026-06-01T00:00:00Z",
        )
    monkeypatch.undo()
    doc = json.loads(registry.read_text())
    doc["issuers"][0]["keys"][0]["purposes"] = [
        "audit_export"
    ]  # a third state, neither committed nor intended
    registry.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(
        kl.LifecycleError, match="neither the committed nor the pending"
    ):
        kl.revoke(
            registry,
            issuer=ISSUER,
            ed_pub=_pubs(ED_A, ML_A)[0],
            revoked_at="2026-07-01T00:00:00Z",
        )
