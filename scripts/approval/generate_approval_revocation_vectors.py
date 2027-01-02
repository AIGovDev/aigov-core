"""Generates contracts/approval-revocation/vectors.json (aigov.approval_revocation.v1).

Expectations are written by hand below. The generator runs the Python reference on every case and stops on any difference.
Results are compared by outcome ("revoked" with its approval ids, or "refused"), so the Rust verifier is not required to reproduce
Python's wording. The seeds derive from public labels: test keys only.
"""
from __future__ import annotations

import copy
import hashlib
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python"))

from aigov_py import authorization_hybrid as ah
from aigov_py.crypto_trust import load_trust, sign_envelope
from aigov_py.hybrid_export import public_keys

OUT = ROOT / "contracts" / "approval-revocation" / "vectors.json"
NOW = "2030-01-01T00:00:00Z"


def utc(text: str) -> datetime:
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)


def seeds(label: str) -> tuple[bytes, bytes]:
    return (
        hashlib.sha256(f"approval-revocation-vectors/{label}/ed25519".encode()).digest(),
        hashlib.sha256(f"approval-revocation-vectors/{label}/ml-dsa-65".encode()).digest(),
    )


def key_entry(label: str, purpose: str, tenants: list[str], revoked: str | None = None) -> dict:
    ed, ml = seeds(label)
    ed_pub, ml_pub = public_keys(ed, ml)
    return {"profile": "hybrid-v1", "ed25519_public_key_base64": ed_pub, "ml_dsa_65_public_key_base64": ml_pub,
            "purposes": [purpose], "tenants": tenants, "active_from_utc": "2020-01-01T00:00:00Z",
            "active_until_utc": None, "revoked_at_utc": revoked}


def trust_doc(revoked: str | None = None) -> dict:
    return {"schema": "aigov.crypto_trust.v3", "issuers": [
        {"issuer_id": "core", "keys": [
            key_entry("core-approval-revoker", "approval_revocation", ["t1"], revoked=revoked),
            key_entry("core-authorization-revoker", "authorization_revocation", ["t1"]),
            key_entry("core-approval-revoker-t2", "approval_revocation", ["t2"]),
        ]}]}


def payload(ids=("ap-1", "ap-2"), effective="2029-12-31T12:00:00Z", tenant="t1", revocation_id="rev-1") -> dict:
    return {"schema": ah.APPROVAL_REVOCATION_SCHEMA, "revocation_id": revocation_id, "tenant_id": tenant,
            "revoked_approval_ids": list(ids), "effective_at_utc": effective}


def sign(purpose: str, label: str, body: dict, trust: dict, now: str = "2029-12-31T12:00:00Z") -> dict:
    ed, ml = seeds(label)
    envelope = sign_envelope(purpose=purpose, issuer_id="core", signer=label, created_at_utc="2029-12-31T12:00:00Z",
                             expires_at_utc=None, payload=body, ed25519_seed=ed, ml_dsa_65_seed=ml,
                             trust=load_trust(trust), now=utc(now))
    return {"envelope": envelope, "payload": body}


def case(name, artifact, trust, expected, tenant="t1", now=NOW, note=""):
    return {"name": name, "note": note, "trust": trust, "artifact": artifact, "tenant": tenant, "now_utc": now, "expected": expected}


def build_cases() -> list[dict]:
    t = trust_doc()
    good = sign("approval_revocation", "core-approval-revoker", payload(), t)
    cases = [
        case("valid_revocation_names_both_approvals", good, t, {"result": "revoked", "approval_ids": ["ap-1", "ap-2"]}),
        case("not_yet_effective_contributes_nothing",
             sign("approval_revocation", "core-approval-revoker", payload(effective="2030-06-01T00:00:00Z"), t), t,
             {"result": "revoked", "approval_ids": []}, now="2030-01-01T00:00:00Z"),
        case("same_artifact_read_before_its_effect_time",
             sign("approval_revocation", "core-approval-revoker", payload(effective="2030-06-01T00:00:00Z"), t), t,
             {"result": "revoked", "approval_ids": []}, now="2029-12-31T13:00:00Z"),
        case("authorization_revocation_purpose_cannot_revoke_an_approval",
             sign("authorization_revocation", "core-authorization-revoker", payload(), t), t, {"result": "refused"},
             note="purpose confusion: an authorization-revocation key signs an approval-revocation schema"),
        case("tampered_id_list_fails_signature",
             {"envelope": good["envelope"], "payload": payload(ids=("ap-1", "ap-9"))}, t, {"result": "refused"}),
        case("tampered_effective_time_fails_signature",
             {"envelope": good["envelope"], "payload": payload(effective="2029-12-31T11:00:00Z")}, t, {"result": "refused"}),
        case("revocation_for_another_tenant_is_refused", good, t, {"result": "refused"}, tenant="t2",
             note="key is bound to t1; the request is for t2"),
        case("tenant_field_differs_from_scope",
             sign("approval_revocation", "core-approval-revoker", payload(tenant="t2"), t), t, {"result": "refused"}),
        case("key_revoked_before_verification_time",
             good, trust_doc(revoked="2029-12-31T12:30:00Z"), {"result": "refused"}, now=NOW),
        case("non_string_approval_id_is_malformed",
             sign("approval_revocation", "core-approval-revoker", {**payload(), "revoked_approval_ids": ["ap-1", 7]}, t), t,
             {"result": "refused"}),
        case("empty_list_revokes_nothing",
             sign("approval_revocation", "core-approval-revoker", payload(ids=()), t), t, {"result": "revoked", "approval_ids": []}),
    ]
    return cases


def observe(c: dict) -> dict:
    trust = load_trust(c["trust"])
    now = utc(c["now_utc"])
    times = ah.Times(now=now, key_time=now)
    try:
        ids = ah.approval_revoked_ids(c["artifact"]["envelope"], c["artifact"]["payload"], trust, times, c["tenant"])
        return {"result": "revoked", "approval_ids": sorted(ids)}
    except ah.AuthRefused:
        return {"result": "refused"}


def main() -> None:
    cases = build_cases()
    bad = [(c["name"], c["expected"], observe(c)) for c in cases if observe(c) != c["expected"]]
    if bad:
        for b in bad:
            print("MISMATCH", b, file=sys.stderr)
        sys.exit(1)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps({"schema": "aigov.approval_revocation_vectors.v1", "purpose": "approval_revocation",
                               "cases": cases}, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {len(cases)} approval revocation vectors to {OUT}")


if __name__ == "__main__":
    main()
