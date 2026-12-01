#!/usr/bin/env python3
"""Verify a release candidate's digests, source revision, SBOM association, and provenance statement.

Offline checks (always run):
  1. SHA256SUMS lists every file in the release directory, and nothing else. Paths must be relative and stay inside the directory.
     Every listed digest must match the file.
  2. The Core binary embeds the source revision (it is built with AIGOV_BUILD_REVISION, so the full commit SHA is in the binary).
  3. Both CycloneDX SBOMs validate, and each records the same source revision (metadata property ``aigov:source-revision``).
  4. A provenance statement (in-toto Statement with a SLSA v1 predicate), if given, has a subject for every release artifact with a
     matching sha256, and records the source commit in ``resolvedDependencies[].digest.gitCommit``.

Online check (opt-in, ``--identity``): ``gh attestation verify`` for each artifact, against the expected signer workflow. It proves the
Sigstore signing identity and the workflow run. It needs GitHub and is not run by the tests.

Usage: verify_release_provenance.py --dist DIR --revision SHA [--statement FILE] [--identity REPO WORKFLOW]
Exit code 0 means every check passed. Every failure is printed as FAIL.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts" / "sbom"))

SHA_RE = re.compile(r"^[0-9a-f]{40}$")
DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
SUMS = "SHA256SUMS"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PREDICATE_TYPE = "https://slsa.dev/provenance/v1"
REQUIRED = ("aigov_audit", "sbom/rust-core.cdx.json", "sbom/python-aigov.cdx.json")


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _safe_relative(rel: str) -> bool:
    p = Path(rel)
    return bool(rel) and not p.is_absolute() and ".." not in p.parts and rel not in (".", "")


def parse_sums(text: str) -> tuple[dict[str, str], list[str]]:
    entries: dict[str, str] = {}
    errors: list[str] = []
    for n, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        m = re.match(r"^([0-9a-f]{64}) [ *](.+)$", line)
        if not m:
            errors.append(f"SHA256SUMS line {n} is malformed")
            continue
        digest, rel = m.group(1), m.group(2)
        if not _safe_relative(rel):
            errors.append(f"SHA256SUMS line {n}: path {rel!r} is not a relative path inside the release")
            continue
        if rel in entries:
            errors.append(f"SHA256SUMS lists {rel!r} twice")
            continue
        entries[rel] = digest
    return entries, errors


def check_digests(dist: Path) -> tuple[dict[str, str], list[str]]:
    errors: list[str] = []
    sums_path = dist / SUMS
    if not sums_path.is_file():
        return {}, [f"{SUMS} is missing"]
    entries, parse_errors = parse_sums(sums_path.read_text(encoding="utf-8"))
    errors += parse_errors
    actual = {str(p.relative_to(dist)) for p in dist.rglob("*") if p.is_file() and p.name != SUMS}
    for rel in sorted(actual - set(entries)):
        errors.append(f"{rel} is in the release but not listed in {SUMS}")
    for rel in sorted(set(entries) - actual):
        errors.append(f"{rel} is listed in {SUMS} but missing from the release")
    for rel, digest in sorted(entries.items()):
        f = dist / rel
        if f.is_file() and _sha256(f) != digest:
            errors.append(f"digest mismatch for {rel}")
    for req in REQUIRED:
        if req not in entries:
            errors.append(f"required release artifact {req} is not listed in {SUMS}")
    return entries, errors


def check_binary_revision(dist: Path, revision: str) -> list[str]:
    binary = dist / "aigov_audit"
    if not binary.is_file():
        return ["aigov_audit is missing"]
    if revision.encode() not in binary.read_bytes():
        return [f"aigov_audit does not embed source revision {revision}"]
    return []


def check_sboms(dist: Path, revision: str) -> list[str]:
    from validate_sbom import validate  # scripts/sbom

    errors: list[str] = []
    sbom_dir = dist / "sbom"
    if not sbom_dir.is_dir():
        return ["sbom/ is missing"]
    errors += [f"SBOM: {e}" for e in validate(sbom_dir)]
    for name in ("rust-core.cdx.json", "python-aigov.cdx.json"):
        f = sbom_dir / name
        if not f.is_file():
            errors.append(f"{name} is missing")
            continue
        doc = json.loads(f.read_text(encoding="utf-8"))
        props = {p.get("name"): p.get("value") for p in doc.get("metadata", {}).get("properties", [])}
        if props.get("aigov:source-revision") != revision:
            errors.append(f"{name} does not record source revision {revision}")
    return errors


def check_statement(statement: Path, dist: Path, entries: dict[str, str], revision: str) -> list[str]:
    errors: list[str] = []
    try:
        st = json.loads(statement.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return [f"provenance statement unreadable: {exc}"]
    if st.get("_type") != STATEMENT_TYPE:
        errors.append("provenance statement has the wrong _type")
    if st.get("predicateType") != PREDICATE_TYPE:
        errors.append("provenance statement has the wrong predicateType")
    subjects = {}
    for s in st.get("subject", []):
        digest = (s.get("digest") or {}).get("sha256", "")
        if not DIGEST_RE.match(digest):
            errors.append(f"subject {s.get('name')!r} has no valid sha256")
            continue
        subjects[s.get("name")] = digest
    for rel, digest in entries.items():
        if rel in ("SHA256SUMS",) or rel.endswith(".jsonl"):
            continue
        if rel not in subjects:
            errors.append(f"artifact {rel} has no subject in the provenance statement")
        elif subjects[rel] != digest:
            errors.append(f"provenance subject digest for {rel} differs from {SUMS}")
    deps = st.get("predicate", {}).get("buildDefinition", {}).get("resolvedDependencies", [])
    commits = {d.get("digest", {}).get("gitCommit") for d in deps}
    if revision not in commits:
        errors.append(f"provenance does not record source commit {revision}")
    return errors


def check_identity(dist: Path, entries: dict[str, str], repo: str, workflow: str) -> list[str]:
    """Online: the Sigstore identity and the workflow run. Not used by the offline tests."""
    errors: list[str] = []
    for rel in entries:
        if rel.endswith(".jsonl") or rel == SUMS:
            continue
        r = subprocess.run(["gh", "attestation", "verify", str(dist / rel), "--repo", repo, "--signer-workflow", workflow],
                           capture_output=True, text=True)
        if r.returncode != 0:
            errors.append(f"gh attestation verify failed for {rel}: {r.stderr.strip()[:200]}")
    return errors


def verify(dist: Path, revision: str, statement: Path | None = None, identity: tuple[str, str] | None = None) -> list[str]:
    errors: list[str] = []
    if not SHA_RE.match(revision):
        return [f"revision {revision!r} is not a full commit SHA"]
    entries, digest_errors = check_digests(dist)
    errors += digest_errors
    errors += check_binary_revision(dist, revision)
    errors += check_sboms(dist, revision)
    if statement is not None:
        errors += check_statement(statement, dist, entries, revision)
    if identity is not None:
        errors += check_identity(dist, entries, identity[0], identity[1])
    return errors


def main(argv: list[str]) -> int:
    import argparse

    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dist", required=True, type=Path)
    ap.add_argument("--revision", required=True)
    ap.add_argument("--statement", type=Path)
    ap.add_argument("--identity", nargs=2, metavar=("REPO", "WORKFLOW"))
    args = ap.parse_args(argv)
    errors = verify(args.dist, args.revision, args.statement, tuple(args.identity) if args.identity else None)
    for e in errors:
        print("FAIL", e)
    print("ok" if not errors else f"{len(errors)} problem(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
