#!/usr/bin/env python3
"""Generate CycloneDX 1.5 SBOMs for the Rust Core and the Python package, from the resolved dependency sets.

Rust: `cargo metadata --locked` (the exact resolution in rust/Cargo.lock).
Python: the packages installed in the given interpreter's environment (uv or pip), for the package's runtime environment.

Usage: generate_sbom.py <output-dir> <python-interpreter>
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import uuid
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]


def _component(name: str, version: str, purl: str, scope: str = "required") -> dict:
    return {"type": "library", "bom-ref": purl, "name": name, "version": version, "purl": purl, "scope": scope}


def rust_sbom() -> dict:
    meta = json.loads(subprocess.run(["cargo", "metadata", "--locked", "--format-version", "1"], cwd=REPO / "rust",
                                     capture_output=True, text=True, check=True).stdout)
    root_ids = {p["id"] for p in meta["packages"] if p["source"] is None}
    components = []
    for p in meta["packages"]:
        if p["source"] is None:
            continue  # the workspace's own crate is the root component
        components.append(_component(p["name"], p["version"], f"pkg:cargo/{p['name']}@{p['version']}"))
    root = next(p for p in meta["packages"] if p["source"] is None and p["name"] == "aigov_audit")
    return _bom("aigov_audit", root["version"], "pkg:cargo/aigov_audit@" + root["version"], components)


def python_sbom(python: str) -> dict:
    # uv-created environments have no pip module, so the list comes from uv for that interpreter.
    out = subprocess.run(["uv", "pip", "list", "--format", "json", "--python", python], capture_output=True, text=True, check=True).stdout
    pkgs = json.loads(out)
    components = [_component(p["name"], p["version"], f"pkg:pypi/{p['name'].lower()}@{p['version']}") for p in pkgs
                  if p["name"].lower() not in {"pip", "setuptools", "wheel", "uv"}]
    return _bom("aigov-py", "runtime-environment", "pkg:pypi/aigov-py", components)


def _bom(name: str, version: str, purl: str, components: list[dict]) -> dict:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, purl + version)}",
        "version": 1,
        "metadata": {
            "component": {"type": "application", "name": name, "version": version, "purl": purl},
            # Binds the SBOM to the source it was generated from. The release verifier requires this to equal the release commit.
            "properties": [{"name": "aigov:source-revision", "value": os.environ.get("SOURCE_REVISION", "")}],
        },
        "components": sorted(components, key=lambda c: c["purl"]),
    }


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__)
        return 2
    out = Path(argv[0])
    out.mkdir(parents=True, exist_ok=True)
    rust = rust_sbom()
    # Make the interpreter path absolute, without following symlinks: a venv's python is a symlink, and following it reaches the
    # base interpreter, which does not have the venv's packages. uv runs from another directory, so the path must be absolute.
    python = python_sbom(os.path.abspath(argv[1]))
    (out / "rust-core.cdx.json").write_text(json.dumps(rust, indent=2, sort_keys=True) + "\n")
    (out / "python-aigov.cdx.json").write_text(json.dumps(python, indent=2, sort_keys=True) + "\n")
    print(f"rust components: {len(rust['components'])}; python components: {len(python['components'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
