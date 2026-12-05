"""T14: the read-only staging provenance verifier passes only when every requested check holds (negative controls included)."""

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "staging"))
import verify_staging_provenance as v  # noqa: E402

DIG = "sha256:" + "a" * 64
REV = "1" * 40


def _listing(tmp_path, *items):
    p = tmp_path / "listing.json"
    p.write_text(json.dumps(list(items)), encoding="utf-8")
    return p


def _dep(i, status="SUCCESS", created="2026-12-01T00:00:00Z", digest=DIG, rev=REV):
    meta = {"imageDigest": digest}
    if rev is not None:
        meta["commitHash"] = rev
    return {"id": i, "status": status, "createdAt": created, "meta": meta}


def test_passes_when_every_requested_check_holds(tmp_path):
    p = _listing(tmp_path, _dep("d1"))
    assert v.main([str(p), "--expect-deployment", "d1", "--expect-digest", DIG, "--expect-revision", REV]) == 0


def test_digest_mismatch_fails(tmp_path):
    p = _listing(tmp_path, _dep("d1", digest="sha256:" + "b" * 64))
    assert v.main([str(p), "--expect-digest", DIG]) == 1


def test_missing_revision_fails_even_when_the_digest_matches(tmp_path):
    p = _listing(tmp_path, _dep("d1", rev=None))
    assert v.main([str(p), "--expect-digest", DIG, "--expect-revision", REV]) == 1


def test_revision_mismatch_fails(tmp_path):
    p = _listing(tmp_path, _dep("d1", rev="2" * 40))
    assert v.main([str(p), "--expect-revision", REV]) == 1


def test_a_failed_newer_deployment_is_not_the_current_one(tmp_path):
    p = _listing(tmp_path, _dep("old", created="2026-11-01T00:00:00Z"), _dep("new", status="FAILED", created="2026-12-02T00:00:00Z"))
    assert v.main([str(p), "--expect-deployment", "old"]) == 0
    assert v.main([str(p), "--expect-deployment", "new"]) == 1


def test_no_success_deployment_fails(tmp_path):
    p = _listing(tmp_path, _dep("d1", status="FAILED"))
    assert v.main([str(p)]) == 1


def test_an_empty_listing_fails(tmp_path):
    p = _listing(tmp_path)
    assert v.main([str(p)]) == 1


def test_malformed_expectations_are_refused_with_exit_2(tmp_path):
    p = _listing(tmp_path, _dep("d1"))
    assert v.main([str(p), "--expect-digest", "sha256:XYZ"]) == 2
    assert v.main([str(p), "--expect-revision", "abc"]) == 2
