#!/usr/bin/env python3
"""Validate SBOMs against the sources they describe.

Rust: the component set must equal the crates named in rust/Cargo.lock (excluding the workspace crate), with the same versions.
Python: every component has a name, a version and a purl, and the document is CycloneDX 1.5.

Usage: validate_sbom.py <sbom-dir>
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]


def lock_packages() -> set[tuple[str, str]]:
    text = (REPO / "rust" / "Cargo.lock").read_text()
    pairs = set()
    for block in text.split("[[package]]")[1:]:
        name = re.search(r'^name = "([^"]+)"', block, re.M)
        version = re.search(r'^version = "([^"]+)"', block, re.M)
        source = re.search(r'^source = ', block, re.M)
        if name and version and source:  # registry or git dependencies; path packages have no source
            pairs.add((name.group(1), version.group(1)))
    return pairs


def validate(out: Path) -> list[str]:
    errors = []
    rust = json.loads((out / "rust-core.cdx.json").read_text())
    python = json.loads((out / "python-aigov.cdx.json").read_text())
    for label, doc in (("rust", rust), ("python", python)):
        if doc.get("bomFormat") != "CycloneDX" or doc.get("specVersion") != "1.5":
            errors.append(f"{label}: not CycloneDX 1.5")
        for c in doc["components"]:
            if not (c.get("name") and c.get("version") and c.get("purl", "").startswith("pkg:")):
                errors.append(f"{label}: incomplete component {c.get('name')}")
    rust_set = {(c["name"], c["version"]) for c in rust["components"]}
    expected = lock_packages()
    missing = expected - rust_set
    extra = rust_set - expected
    if missing:
        errors.append(f"rust: {len(missing)} locked crates missing from the SBOM, e.g. {sorted(missing)[:3]}")
    if extra:
        errors.append(f"rust: {len(extra)} SBOM components not in Cargo.lock, e.g. {sorted(extra)[:3]}")
    return errors


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print(__doc__)
        return 2
    errors = validate(Path(argv[0]))
    for e in errors:
        print("FAIL", e)
    print("ok" if not errors else f"{len(errors)} problem(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
