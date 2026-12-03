"""Release provenance verifier (R11): positive control and one negative control per property it checks.

The release directory is built here with the real SBOM generator, so the SBOM checks run against real data. The online signer-identity
check (``gh attestation verify``) is not tested here: it needs GitHub and a real attestation, and it runs in the workflow.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts" / "release"))
sys.path.insert(0, str(REPO / "scripts" / "sbom"))

import verify_release_provenance as V  # noqa: E402

REVISION = "a" * 40
OTHER = "b" * 40


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _build_release(root: Path, revision: str = REVISION, sbom_revision: str | None = None) -> Path:
    """A release directory shaped like the workflow's: binary, wheel, sdist, SBOMs, SHA256SUMS."""
    dist = root / "dist"
    dist.mkdir(parents=True)
    (dist / "aigov_audit").write_bytes(b"\x7fELF-test-binary build_revision=" + revision.encode() + b"\n")
    (dist / "aigov_py-0.2.1-py3-none-any.whl").write_bytes(b"wheel-bytes")
    (dist / "aigov_py-0.2.1.tar.gz").write_bytes(b"sdist-bytes")
    env = {**os.environ, "SOURCE_REVISION": sbom_revision or revision}
    subprocess.run([sys.executable, str(REPO / "scripts" / "sbom" / "generate_sbom.py"), str(dist / "sbom"), sys.executable],
                   check=True, env=env, capture_output=True, cwd=REPO)
    files = sorted(str(p.relative_to(dist)) for p in dist.rglob("*") if p.is_file())
    lines = "".join(f"{_sha(dist / rel)}  {rel}\n" for rel in files)
    (dist / "SHA256SUMS").write_text(lines, encoding="utf-8")
    return dist


def _statement(dist: Path, revision: str = REVISION, drop: str | None = None, digest_override: dict | None = None) -> Path:
    subjects = []
    for rel in V.REQUIRED + ("aigov_py-0.2.1-py3-none-any.whl", "aigov_py-0.2.1.tar.gz", "sbom/python-aigov.cdx.json", "SHA256SUMS"):
        if rel == drop:
            continue
        digest = (digest_override or {}).get(rel, _sha(dist / rel))
        subjects.append({"name": rel, "digest": {"sha256": digest}})
    stmt = {
        "_type": V.STATEMENT_TYPE,
        "predicateType": V.PREDICATE_TYPE,
        "subject": subjects,
        "predicate": {"buildDefinition": {"resolvedDependencies": [{"uri": "git+https://example.invalid/repo", "digest": {"gitCommit": revision}}]}},
    }
    p = dist.parent / "statement.json"
    p.write_text(json.dumps(stmt), encoding="utf-8")
    return p


@pytest.fixture(scope="module")
def release(tmp_path_factory):
    return _build_release(tmp_path_factory.mktemp("release-ok"))


@pytest.fixture()
def fresh(tmp_path, release):
    """A private copy of the good release, so each negative case changes only its own copy."""
    dst = tmp_path / "copy"
    shutil.copytree(release.parent, dst)
    return dst / "dist"


def test_a_complete_release_passes_every_offline_check(release):
    statement = _statement(release)
    assert V.verify(release, REVISION, statement) == []


def test_a_tampered_binary_is_refused_by_its_digest(fresh):
    (fresh / "aigov_audit").write_bytes(b"\x7fELF-tampered build_revision=" + REVISION.encode())
    errors = V.verify(fresh, REVISION)
    assert any("digest mismatch for aigov_audit" in e for e in errors), errors


def test_a_file_not_listed_in_the_checksums_is_refused(fresh):
    (fresh / "extra.txt").write_text("not in the release", encoding="utf-8")
    assert any("extra.txt is in the release but not listed" in e for e in V.verify(fresh, REVISION))


def test_a_listed_file_that_is_missing_is_refused(fresh):
    (fresh / "aigov_py-0.2.1.tar.gz").unlink()
    assert any("listed in SHA256SUMS but missing" in e for e in V.verify(fresh, REVISION))


@pytest.mark.parametrize("entry", ["../escape", "/etc/passwd", "sbom/../../escape"])
def test_a_checksum_path_that_leaves_the_release_is_refused(fresh, entry):
    text = (fresh / "SHA256SUMS").read_text(encoding="utf-8") + f"{'c' * 64}  {entry}\n"
    (fresh / "SHA256SUMS").write_text(text, encoding="utf-8")
    assert any("not a relative path" in e for e in V.verify(fresh, REVISION)), entry


def test_a_missing_required_artifact_is_refused(fresh):
    lines = [line for line in (fresh / "SHA256SUMS").read_text().splitlines() if "aigov_audit" not in line]
    (fresh / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert any("required release artifact aigov_audit" in e for e in V.verify(fresh, REVISION))


def test_a_binary_built_from_another_revision_is_refused(fresh):
    """The binary embeds OTHER. Verifying against REVISION must fail, even though every digest is consistent."""
    binary = fresh / "aigov_audit"
    binary.write_bytes(b"\x7fELF build_revision=" + OTHER.encode())
    text = "".join(f"{_sha(fresh / rel)}  {rel}\n" for rel in sorted(
        str(p.relative_to(fresh)) for p in fresh.rglob("*") if p.is_file() and p.name != "SHA256SUMS"))
    (fresh / "SHA256SUMS").write_text(text, encoding="utf-8")
    assert any("does not embed source revision" in e for e in V.verify(fresh, REVISION))


def test_an_sbom_generated_for_another_revision_is_refused(tmp_path):
    dist = _build_release(tmp_path / "other", revision=REVISION, sbom_revision=OTHER)
    errors = V.verify(dist, REVISION)
    assert any("does not record source revision" in e for e in errors), errors


def test_a_statement_without_a_subject_for_an_artifact_is_refused(release):
    statement = _statement(release, drop="aigov_py-0.2.1-py3-none-any.whl")
    errors = V.verify(release, REVISION, statement)
    assert any("aigov_py-0.2.1-py3-none-any.whl has no subject" in e for e in errors), errors


def test_a_statement_whose_subject_digest_differs_is_refused(release):
    statement = _statement(release, digest_override={"aigov_audit": "f" * 64})
    errors = V.verify(release, REVISION, statement)
    assert any("provenance subject digest for aigov_audit differs" in e for e in errors), errors


def test_a_statement_for_another_source_commit_is_refused(release):
    statement = _statement(release, revision=OTHER)
    errors = V.verify(release, REVISION, statement)
    assert any("does not record source commit" in e for e in errors), errors


def test_a_statement_with_the_wrong_type_is_refused(release):
    statement = _statement(release)
    doc = json.loads(statement.read_text())
    doc["predicateType"] = "https://example.invalid/other"
    statement.write_text(json.dumps(doc))
    assert any("wrong predicateType" in e for e in V.verify(release, REVISION, statement))


def test_a_missing_checksum_file_is_refused(fresh):
    (fresh / "SHA256SUMS").unlink()
    assert V.verify(fresh, REVISION) == ["SHA256SUMS is missing"]


@pytest.mark.parametrize("revision", ["abc", "G" * 40, "a" * 41])
def test_a_revision_that_is_not_a_full_commit_sha_is_refused(release, revision):
    assert V.verify(release, revision) == [f"revision {revision!r} is not a full commit SHA"]
