"""Operational lifecycle of trust-layer signing keys (v3, tenant-bound registries).

Commands:
  generate   create a hybrid key pair; seeds go to 0600 files, only public keys are printed
  register   add a key to a registry (no overwrite; the key must not already be listed)
  rotate     end an old key and start a new one at an explicit cutover time (no gap, no overlap)
  revoke     set a key's revocation time once; a revoked key cannot be revoked again

Every write is atomic (temp file, fsync, rename) and is refused unless the registry matches the sidecar that the last
write recorded. The sidecar holds the serial and SHA-256 of the registry this tool last wrote, so an older copy of
the registry cannot be swapped in (rollback) and an out-of-band edit is detected. Private seeds are never printed.
"""

from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

from aigov_py import crypto_trust as ct
from aigov_py.hybrid_export import public_keys

SIDECAR_SCHEMA = "aigov.registry_state.v1"


class LifecycleError(ValueError):
    pass


def _canonical(value: str, label: str) -> str:
    if not isinstance(value, str) or not ct._TIMESTAMP.fullmatch(value):
        raise LifecycleError(f"{label} must be canonical UTC 'YYYY-MM-DDTHH:MM:SSZ'")
    return value


def _digest(doc: dict[str, Any]) -> str:
    return hashlib.sha256(
        json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _sidecar(path: Path) -> Path:
    return path.with_name(path.name + ".state.json")


def _read_state(path: Path) -> dict[str, Any] | None:
    side = _sidecar(path)
    if not side.exists():
        return None
    state = json.loads(side.read_text(encoding="utf-8"))
    if not isinstance(state, dict) or state.get("schema") != SIDECAR_SCHEMA:
        raise LifecycleError(
            "registry state file is not recognised; refusing to continue"
        )
    return state


def load_registry(path: Path) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Read a registry and check it against the sidecar. Refuses a rollback or an out-of-band edit."""
    doc = json.loads(path.read_text(encoding="utf-8"))
    ct.load_trust(doc)  # strict: a registry that does not load is never edited
    state = _read_state(path)
    if state is not None and state.get("sha256") != _digest(doc):
        raise LifecycleError(
            "registry does not match the last state this tool wrote (edited outside the tool or rolled back)"
        )
    return doc, state


def _atomic_write(path: Path, data: str) -> None:
    fd, tmp = tempfile.mkstemp(
        dir=str(path.parent), prefix=path.name + ".", suffix=".tmp"
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def write_registry(
    path: Path, doc: dict[str, Any], previous: dict[str, Any] | None
) -> dict[str, Any]:
    """Validate, then write the registry and its sidecar atomically. The registry is written before its state."""
    ct.load_trust(doc)  # never write what the strict loader would refuse
    serial = (previous or {}).get("serial", 0) + 1
    state = {"schema": SIDECAR_SCHEMA, "serial": serial, "sha256": _digest(doc)}
    _atomic_write(path, json.dumps(doc, indent=2) + "\n")
    _atomic_write(_sidecar(path), json.dumps(state, indent=2) + "\n")
    return state


def _keys(doc: dict[str, Any], issuer: str) -> list[dict[str, Any]]:
    for entry in doc["issuers"]:
        if entry["issuer_id"] == issuer:
            return entry["keys"]
    raise LifecycleError(f"issuer {issuer!r} is not in the registry")


def _find(doc: dict[str, Any], issuer: str, ed_pub: str) -> dict[str, Any]:
    matches = [
        k for k in _keys(doc, issuer) if k["ed25519_public_key_base64"] == ed_pub
    ]
    if len(matches) != 1:
        raise LifecycleError(
            "the Ed25519 public key is not listed for this issuer (or is listed more than once)"
        )
    return matches[0]


def generate(out_dir: Path) -> dict[str, str]:
    """Create a hybrid key pair. Seeds are written to new 0600 files; the return value holds public material only."""
    out_dir.mkdir(parents=True, exist_ok=True)
    ed_seed = os.urandom(32)
    ml_seed = os.urandom(32)
    for name, seed in (("ed25519.seed", ed_seed), ("ml_dsa_65.seed", ml_seed)):
        fd = os.open(out_dir / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(seed)
    ed_pub, ml_pub = public_keys(ed_seed, ml_seed)
    kid = hashlib.sha256(base64.b64decode(ed_pub)).hexdigest()
    return {
        "ed25519_public_key_base64": ed_pub,
        "ml_dsa_65_public_key_base64": ml_pub,
        "kid_ed25519": kid,
        "ed25519_seed_file": str(out_dir / "ed25519.seed"),
        "ml_dsa_65_seed_file": str(out_dir / "ml_dsa_65.seed"),
    }


def register(
    path: Path,
    *,
    issuer: str,
    ed_pub: str,
    ml_pub: str,
    purposes: list[str],
    tenants: list[str],
    active_from: str,
    active_until: str | None = None,
) -> dict[str, Any]:
    doc, state = load_registry(path)
    updated = copy.deepcopy(doc)
    if any(
        k["ed25519_public_key_base64"] == ed_pub
        or k["ml_dsa_65_public_key_base64"] == ml_pub
        for issuer_entry in updated["issuers"]
        for k in issuer_entry["keys"]
    ):
        raise LifecycleError("this key is already listed; a key is registered once")
    _keys(updated, issuer).append(
        {
            "profile": "hybrid-v1",
            "ed25519_public_key_base64": ed_pub,
            "ml_dsa_65_public_key_base64": ml_pub,
            "purposes": list(purposes),
            "tenants": list(tenants),
            "active_from_utc": _canonical(active_from, "active_from_utc"),
            "active_until_utc": None
            if active_until is None
            else _canonical(active_until, "active_until_utc"),
            "revoked_at_utc": None,
        }
    )
    write_registry(path, updated, state)
    return updated


def rotate(
    path: Path,
    *,
    issuer: str,
    old_ed_pub: str,
    new_ed_pub: str,
    new_ml_pub: str,
    cutover: str,
) -> dict[str, Any]:
    """The old key stops being valid at the cutover; the new key is valid from the same instant. No gap, no overlap."""
    doc, state = load_registry(path)
    cutover = _canonical(cutover, "cutover")
    updated = copy.deepcopy(doc)
    old = _find(updated, issuer, old_ed_pub)
    if old["revoked_at_utc"] is not None:
        raise LifecycleError(
            "the old key is revoked; rotation starts from an active key"
        )
    if old["active_until_utc"] is not None:
        raise LifecycleError(
            "the old key already has an end time; rotation refuses to move it"
        )
    if not (old["active_from_utc"] < cutover):
        raise LifecycleError("the cutover must be after the old key became active")
    old["active_until_utc"] = cutover
    _keys(updated, issuer).append(
        {
            "profile": "hybrid-v1",
            "ed25519_public_key_base64": new_ed_pub,
            "ml_dsa_65_public_key_base64": new_ml_pub,
            "purposes": list(old["purposes"]),
            "tenants": list(old["tenants"]),
            "active_from_utc": cutover,
            "active_until_utc": None,
            "revoked_at_utc": None,
        }
    )
    write_registry(path, updated, state)
    return updated


def revoke(path: Path, *, issuer: str, ed_pub: str, revoked_at: str) -> dict[str, Any]:
    """Set the revocation time once. A revoked key cannot be revoked again, so the time cannot be moved later."""
    doc, state = load_registry(path)
    updated = copy.deepcopy(doc)
    key = _find(updated, issuer, ed_pub)
    if key["revoked_at_utc"] is not None:
        raise LifecycleError("the key is already revoked; its revocation time is final")
    key["revoked_at_utc"] = _canonical(revoked_at, "revoked_at")
    write_registry(path, updated, state)
    return updated


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("generate")
    g.add_argument("--out-dir", required=True)
    r = sub.add_parser("register")
    r.add_argument("--registry", required=True)
    r.add_argument("--issuer", required=True)
    r.add_argument("--ed25519-public", required=True)
    r.add_argument("--ml-dsa-65-public", required=True)
    r.add_argument("--purposes", required=True)
    r.add_argument("--tenants", required=True)
    r.add_argument("--active-from", required=True)
    r.add_argument("--active-until")
    t = sub.add_parser("rotate")
    t.add_argument("--registry", required=True)
    t.add_argument("--issuer", required=True)
    t.add_argument("--old-ed25519-public", required=True)
    t.add_argument("--new-ed25519-public", required=True)
    t.add_argument("--new-ml-dsa-65-public", required=True)
    t.add_argument("--cutover", required=True)
    v = sub.add_parser("revoke")
    v.add_argument("--registry", required=True)
    v.add_argument("--issuer", required=True)
    v.add_argument("--ed25519-public", required=True)
    v.add_argument("--revoked-at", required=True)
    args = parser.parse_args(argv)
    try:
        if args.cmd == "generate":
            print(json.dumps(generate(Path(args.out_dir)), indent=2))
        elif args.cmd == "register":
            register(
                Path(args.registry),
                issuer=args.issuer,
                ed_pub=args.ed25519_public,
                ml_pub=args.ml_dsa_65_public,
                purposes=[p.strip() for p in args.purposes.split(",") if p.strip()],
                tenants=[t.strip() for t in args.tenants.split(",") if t.strip()],
                active_from=args.active_from,
                active_until=args.active_until,
            )
        elif args.cmd == "rotate":
            rotate(
                Path(args.registry),
                issuer=args.issuer,
                old_ed_pub=args.old_ed25519_public,
                new_ed_pub=args.new_ed25519_public,
                new_ml_pub=args.new_ml_dsa_65_public,
                cutover=args.cutover,
            )
        elif args.cmd == "revoke":
            revoke(
                Path(args.registry),
                issuer=args.issuer,
                ed_pub=args.ed25519_public,
                revoked_at=args.revoked_at,
            )
    except (LifecycleError, ct.CryptoTrustError, OSError, ValueError, KeyError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    if args.cmd != "generate":
        print("ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
