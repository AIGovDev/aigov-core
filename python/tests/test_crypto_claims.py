"""Claim lock: the only signature algorithm AIGov Core accepts is Ed25519.

The repository documents that no post-quantum algorithm is implemented (docs/security/crypto-agility-and-pqc-plan.md,
docs/security/pqc-checklist-status-2026-12-05.md). These tests fail if an additional algorithm is accepted without the
documentation being updated in the same change, so the documented claim cannot silently drift from the code.
"""

from __future__ import annotations

from pathlib import Path

from aigov_py import audit_export_signing, policy_bundle_signing

ROOT = Path(__file__).resolve().parents[2]
PQC_NAMES = ("ML-DSA", "ML-KEM", "SLH-DSA", "Dilithium", "Kyber", "Falcon", "SPHINCS")


def test_only_ed25519_is_accepted_for_policy_records() -> None:
    assert policy_bundle_signing.ALLOWED_SIGNATURE_ALGS == frozenset({"Ed25519"})


def test_export_path_shares_the_same_allowlist() -> None:
    assert audit_export_signing.ALLOWED_SIGNATURE_ALGS is policy_bundle_signing.ALLOWED_SIGNATURE_ALGS


def test_no_post_quantum_algorithm_is_in_the_allowlist() -> None:
    for alg in policy_bundle_signing.ALLOWED_SIGNATURE_ALGS:
        for name in PQC_NAMES:
            assert name.lower() not in alg.lower(), f"{alg!r} looks post-quantum; update the PQC documentation first"


def test_pqc_status_statement_is_still_the_documented_one() -> None:
    plan = (ROOT / "docs/security/crypto-agility-and-pqc-plan.md").read_text(encoding="utf-8")
    assert "No post-quantum algorithm is in production code." in plan
    assert "AIGov is **not** \"quantum-safe\"." in plan
    checklist = (ROOT / "docs/security/pqc-checklist-status-2026-12-05.md").read_text(encoding="utf-8")
    assert "Design only. Nothing implemented." in checklist
