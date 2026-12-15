#!/usr/bin/env python3
"""Release signing and provenance verification (Ed25519).

Signing writes three files next to the artifacts:
  SHA256SUMS            sha256 of every artifact, one per line
  SHA256SUMS.sig        Ed25519 signature over SHA256SUMS, base64
  provenance.json       the source revision, the toolchain, the builder, and the SHA-256 of SHA256SUMS

Verification checks the signature with a pinned public key, recomputes every artifact hash, and checks the provenance against SHA256SUMS.

This module never creates a production key. The signing key path is an explicit argument. A path that looks like a production key (a path
containing "prod", "production", or "release-key" outside a test directory) is refused. Test keys are generated under a temporary directory.

Usage:
  release_signing.py sign   <artifact-dir> <private-key-file> <source-revision>
  release_signing.py verify <artifact-dir> <public-key-b64-file>
"""

from __future__ import annotations

import base64
import hashlib
import json
import platform
import subprocess
import sys
from pathlib import Path

SUMS = "SHA256SUMS"
SIG = "SHA256SUMS.sig"
PROVENANCE = "provenance.json"
PRODUCTION_HINTS = ("prod", "production", "release-key")


class RefusedKey(RuntimeError):
    pass


def _refuse_production_path(path: Path) -> None:
    """Refuse a key whose file name names production. Only a file named test-* is accepted as a test key. The directory is not consulted:
    temporary directories contain the word 'test' and must not disable the check."""
    name = path.name.lower()
    if name.startswith("test-"):
        return
    if any(h in name for h in PRODUCTION_HINTS):
        raise RefusedKey(f"refusing to use {path}: it looks like a production signing key; use a test-* key or an approved key store")


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _artifacts(directory: Path) -> list[Path]:
    return sorted(p for p in directory.iterdir() if p.is_file() and p.name not in {SUMS, SIG, PROVENANCE})


def _toolchain() -> dict:
    rustc = subprocess.run(["rustc", "--version"], capture_output=True, text=True).stdout.strip()
    return {"rustc": rustc, "python": platform.python_version(), "platform": platform.platform()}


def sign(directory: Path, key_file: Path, source_revision: str) -> None:
    _refuse_production_path(key_file)
    from nacl.signing import SigningKey

    seed = base64.b64decode(key_file.read_text().strip())
    key = SigningKey(seed)
    lines = [f"{_sha256(p)}  {p.name}" for p in _artifacts(directory)]
    sums = "\n".join(lines) + "\n"
    (directory / SUMS).write_text(sums)
    signature = key.sign(sums.encode()).signature
    (directory / SIG).write_text(base64.b64encode(signature).decode() + "\n")
    provenance = {
        "source_revision": source_revision,
        "artifacts": {p.name: _sha256(p) for p in _artifacts(directory)},
        "sums_sha256": hashlib.sha256(sums.encode()).hexdigest(),
        "signer_public_key": base64.b64encode(bytes(key.verify_key)).decode(),
        "toolchain": _toolchain(),
    }
    (directory / PROVENANCE).write_text(json.dumps(provenance, indent=2, sort_keys=True) + "\n")


def verify(directory: Path, public_key_file: Path) -> list[str]:
    from nacl.exceptions import BadSignatureError
    from nacl.signing import VerifyKey

    errors: list[str] = []
    pinned = base64.b64decode(public_key_file.read_text().strip())
    sums_bytes = (directory / SUMS).read_bytes()
    signature = base64.b64decode((directory / SIG).read_text().strip())
    try:
        VerifyKey(pinned).verify(sums_bytes, signature)
    except BadSignatureError:
        errors.append("SHA256SUMS signature does not verify with the pinned key")
    except ValueError:
        errors.append("the pinned key or the signature is malformed")
    provenance = json.loads((directory / PROVENANCE).read_text())
    if provenance.get("signer_public_key") != base64.b64encode(pinned).decode():
        errors.append("provenance names a different signer than the pinned key")
    if provenance.get("sums_sha256") != hashlib.sha256(sums_bytes).hexdigest():
        errors.append("provenance does not match SHA256SUMS")
    listed = {}
    for line in sums_bytes.decode().splitlines():
        digest, name = line.split("  ", 1)
        listed[name] = digest
    for name, digest in listed.items():
        target = directory / name
        if not target.exists():
            errors.append(f"artifact missing: {name}")
        elif _sha256(target) != digest:
            errors.append(f"artifact changed after signing: {name}")
    unlisted = {p.name for p in _artifacts(directory)} - set(listed)
    for name in sorted(unlisted):
        errors.append(f"artifact not covered by SHA256SUMS: {name}")
    return errors


def main(argv: list[str]) -> int:
    if len(argv) >= 1 and argv[0] == "sign" and len(argv) == 4:
        sign(Path(argv[1]), Path(argv[2]), argv[3])
        print("signed")
        return 0
    if len(argv) >= 1 and argv[0] == "verify" and len(argv) == 3:
        errors = verify(Path(argv[1]), Path(argv[2]))
        for e in errors:
            print("FAIL", e)
        print("verified" if not errors else f"{len(errors)} problem(s)")
        return 1 if errors else 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
