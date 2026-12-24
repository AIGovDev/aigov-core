"""Generate the shared Phase 4 authorization vectors (contracts/phase4/vectors.json).

Each case is one verification of an authorization, an approval or a revocation. Expected verdicts are written by hand below; the
generator runs the Python reference on every case and stops if any verdict differs. Test keys are derived from public labels and must
never be used outside tests.
"""

from __future__ import annotations

import hashlib
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python"))

from aigov_py.crypto_trust import load_trust, sign_envelope
from aigov_py.hybrid_export import public_keys

from aigov_py import authorization_hybrid as ah

OUT = ROOT / "contracts" / "phase4" / "vectors.json"
SCHEMA = "aigov.phase4_authorization_vectors.v1"
NOW = "2030-01-01T00:00:00Z"


def utc(text: str) -> datetime:
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)


def seeds(label: str) -> tuple[bytes, bytes]:
    return (
        hashlib.sha256(f"phase4-vectors/{label}/ed25519".encode()).digest(),
        hashlib.sha256(f"phase4-vectors/{label}/ml-dsa-65".encode()).digest(),
    )


def key_entry(
    label: str,
    purpose: str,
    tenants: list[str],
    revoked: str | None = None,
    active_until: str | None = None,
) -> dict:
    ed, ml = seeds(label)
    ed_pub, ml_pub = public_keys(ed, ml)
    return {
        "profile": "hybrid-v1",
        "ed25519_public_key_base64": ed_pub,
        "ml_dsa_65_public_key_base64": ml_pub,
        "purposes": [purpose],
        "tenants": tenants,
        "active_from_utc": "2020-01-01T00:00:00Z",
        "active_until_utc": active_until,
        "revoked_at_utc": revoked,
    }


def trust_doc(
    core_revoked: str | None = None, revoker_revoked: str | None = None
) -> dict:
    return {
        "schema": "aigov.crypto_trust.v3",
        "issuers": [
            {
                "issuer_id": "core",
                "keys": [
                    key_entry(
                        "core-t1",
                        "execution_authorization",
                        ["t1"],
                        revoked=core_revoked,
                    ),
                    key_entry("core-t2", "execution_authorization", ["t2"]),
                ],
            },
            {
                "issuer_id": "approvals",
                "keys": [key_entry("approver", "human_approval", ["t1"])],
            },
            {
                "issuer_id": "revocations",
                "keys": [
                    key_entry(
                        "revoker",
                        "authorization_revocation",
                        ["t1"],
                        revoked=revoker_revoked,
                    )
                ],
            },
        ],
    }


def signed(purpose: str, issuer: str, label: str, payload: dict, trust: dict) -> dict:
    ed, ml = seeds(label)
    envelope = sign_envelope(
        purpose=purpose,
        issuer_id=issuer,
        signer=label,
        created_at_utc="2029-12-31T12:00:00Z",
        expires_at_utc=None,
        payload=payload,
        ed25519_seed=ed,
        ml_dsa_65_seed=ml,
        trust=load_trust(trust),
        now=utc("2029-12-31T12:00:00Z"),
    )
    return {"envelope": envelope, "payload": payload}


HASH = ah.args_binding({"path": "/tmp/report.txt"})
ACTION = {
    "tenant": "t1",
    "tool_name": "write_file",
    "args_binding_hash": HASH,
    "executor_audience": "executor-a",
}


def approval_payload(
    approval_id: str = "appr-1",
    tenant: str = "t1",
    args: str = HASH,
    expires: str = "2030-06-01T00:00:00Z",
) -> dict:
    return ah.build_approval(
        approval_id,
        tenant,
        "alice",
        "write_file",
        args,
        "2029-12-31T12:00:00Z",
        expires,
    )


def auth_payload(
    auth_id: str = "auth-1",
    tenant: str = "t1",
    approval_id: str = "appr-1",
    expires: str = "2030-01-02T00:00:00Z",
    audience: str = "executor-a",
) -> dict:
    return ah.build_authorization(
        auth_id,
        tenant,
        "run-1",
        "write_file",
        HASH,
        audience,
        approval_id,
        "2029-12-31T12:00:00Z",
        expires,
    )


def auth_case(
    name: str,
    auth: dict,
    approval: dict,
    trust: dict,
    action: dict = ACTION,
    now: str = NOW,
    key_time: str = NOW,
    revoked=(),
    consumed=(),
    expect=None,
) -> dict:
    return {
        "name": name,
        "kind": "authorization",
        "input": {
            "authorization": auth,
            "approval": approval,
            "trust": trust,
            "action": action,
            "now": now,
            "key_time": key_time,
            "revoked": list(revoked),
            "consumed": list(consumed),
        },
        "expect": expect or "ok",
    }


def build_cases() -> list[dict]:
    t = trust_doc()
    approval = signed(
        ah.APPROVAL_PURPOSE, "approvals", "approver", approval_payload(), t
    )
    auth = signed(ah.AUTH_PURPOSE, "core", "core-t1", auth_payload(), t)
    cases: list[dict] = [
        auth_case("auth_accepted", auth, approval, t),
        auth_case(
            "auth_expired",
            auth,
            approval,
            t,
            now="2030-01-02T00:00:00Z",
            key_time="2030-01-02T00:00:00Z",
            expect={"refuse_contains": "authorization_expired"},
        ),
        auth_case(
            "auth_not_yet_valid",
            auth,
            approval,
            t,
            now="2029-12-30T00:00:00Z",
            key_time="2029-12-30T00:00:00Z",
            expect={"refuse_contains": "not_yet_valid"},
        ),
        auth_case(
            "auth_tool_substituted",
            auth,
            approval,
            t,
            action={**ACTION, "tool_name": "delete_file"},
            expect={"refuse_contains": "action_mismatch"},
        ),
        auth_case(
            "auth_arguments_substituted",
            auth,
            approval,
            t,
            action={
                **ACTION,
                "args_binding_hash": ah.args_binding({"path": "/etc/passwd"}),
            },
            expect={"refuse_contains": "argument_mismatch"},
        ),
        auth_case(
            "auth_audience_substituted",
            auth,
            approval,
            t,
            action={**ACTION, "executor_audience": "executor-b"},
            expect={"refuse_contains": "audience_mismatch"},
        ),
        auth_case(
            "auth_presented_by_other_tenant",
            auth,
            approval,
            t,
            action={**ACTION, "tenant": "t2"},
            expect={"refuse_contains": "tenant_mismatch"},
        ),
        auth_case(
            "auth_revoked",
            auth,
            approval,
            t,
            revoked=["auth-1"],
            expect={"refuse_contains": "authorization_revoked"},
        ),
        auth_case(
            "auth_replayed",
            auth,
            approval,
            t,
            consumed=["auth-1"],
            expect={"refuse_contains": "authorization_replayed"},
        ),
        auth_case(
            "auth_names_other_approval",
            signed(
                ah.AUTH_PURPOSE,
                "core",
                "core-t1",
                auth_payload(approval_id="appr-OTHER"),
                t,
            ),
            approval,
            t,
            expect={"refuse_contains": "approval_mismatch"},
        ),
        auth_case(
            "auth_outlives_approval",
            signed(
                ah.AUTH_PURPOSE,
                "core",
                "core-t1",
                auth_payload(expires="2030-06-02T00:00:00Z"),
                t,
            ),
            signed(
                ah.APPROVAL_PURPOSE,
                "approvals",
                "approver",
                approval_payload(expires="2030-01-01T06:00:00Z"),
                t,
            ),
            t,
            expect={"refuse_contains": "authorization_outlives_approval"},
        ),
        auth_case(
            "auth_approval_for_other_arguments",
            auth,
            signed(
                ah.APPROVAL_PURPOSE,
                "approvals",
                "approver",
                approval_payload(args=ah.args_binding({"x": 1})),
                t,
            ),
            t,
            expect={"refuse_contains": "approval: argument_mismatch"},
        ),
        auth_case(
            "auth_approval_expired",
            auth,
            signed(
                ah.APPROVAL_PURPOSE,
                "approvals",
                "approver",
                approval_payload(expires="2029-12-31T18:00:00Z"),
                t,
            ),
            t,
            expect={"refuse_contains": "approval: approval_expired"},
        ),
        auth_case(
            "purpose_confusion_approval_as_authorization",
            approval,
            approval,
            t,
            expect={
                "refuse_contains": "not signed for the execution_authorization purpose"
            },
        ),
        auth_case(
            "auth_signature_stripped",
            {
                "envelope": {
                    **auth["envelope"],
                    "signatures": {
                        "ed25519": auth["envelope"]["signatures"]["ed25519"]
                    },
                },
                "payload": auth["payload"],
            },
            approval,
            t,
            expect={"refuse_contains": "signature_missing"},
        ),
        auth_case(
            "auth_profile_downgraded",
            {
                "envelope": {**auth["envelope"], "profile": "classical-ed25519"},
                "payload": auth["payload"],
            },
            approval,
            t,
            expect={"refuse_contains": "unknown_profile"},
        ),
        auth_case(
            "auth_payload_tampered",
            {
                "envelope": auth["envelope"],
                "payload": {**auth["payload"], "executor_audience": "executor-evil"},
            },
            approval,
            t,
            expect={"refuse_contains": "payload_digest_mismatch"},
        ),
        auth_case(
            "auth_signed_for_other_tenant_key",
            signed(ah.AUTH_PURPOSE, "core", "core-t2", auth_payload(), trust_doc()),
            approval,
            t,
            expect={"refuse_contains": "tenant_not_covered"},
        ),
    ]
    revoked_trust = trust_doc(core_revoked="2030-06-01T00:00:00Z")
    revoked_auth = signed(
        ah.AUTH_PURPOSE, "core", "core-t1", auth_payload(), revoked_trust
    )
    cases.append(
        auth_case(
            "auth_judged_at_key_time_before_revocation",
            revoked_auth,
            approval,
            revoked_trust,
            key_time="2029-12-31T13:00:00Z",
        )
    )
    cases.append(
        auth_case(
            "auth_judged_now_after_key_revocation",
            revoked_auth,
            approval,
            revoked_trust,
            now="2030-07-01T00:00:00Z",
            key_time="2030-07-01T00:00:00Z",
            expect={"refuse_contains": "key_revoked"},
        )
    )
    # Approval on its own.
    cases.append(
        {
            "name": "approval_accepted",
            "kind": "approval",
            "input": {
                "envelope": approval["envelope"],
                "payload": approval["payload"],
                "trust": t,
                "action": ACTION,
                "now": NOW,
                "key_time": NOW,
            },
            "expect": "ok",
        }
    )
    # Revocations.
    rev = signed(
        ah.REVOCATION_PURPOSE,
        "revocations",
        "revoker",
        ah.build_revocation("rev-1", "t1", ["auth-1"], "2029-12-31T23:00:00Z"),
        t,
    )
    cases.append(
        {
            "name": "revocation_effective",
            "kind": "revocation",
            "input": {
                "envelope": rev["envelope"],
                "payload": rev["payload"],
                "trust": t,
                "tenant": "t1",
                "now": NOW,
                "key_time": NOW,
            },
            "expect": {"revoked": ["auth-1"]},
        }
    )
    future = signed(
        ah.REVOCATION_PURPOSE,
        "revocations",
        "revoker",
        ah.build_revocation("rev-2", "t1", ["auth-1"], "2030-02-01T00:00:00Z"),
        t,
    )
    cases.append(
        {
            "name": "revocation_not_yet_effective",
            "kind": "revocation",
            "input": {
                "envelope": future["envelope"],
                "payload": future["payload"],
                "trust": t,
                "tenant": "t1",
                "now": NOW,
                "key_time": NOW,
            },
            "expect": {"revoked": []},
        }
    )
    cases.append(
        {
            "name": "revocation_for_other_tenant_refused",
            "kind": "revocation",
            "input": {
                "envelope": rev["envelope"],
                "payload": rev["payload"],
                "trust": t,
                "tenant": "t2",
                "now": NOW,
                "key_time": NOW,
            },
            "expect": {"refuse_contains": "revocation: tenant_mismatch"},
        }
    )
    return cases


def run(case: dict):
    i = case["input"]
    times = ah.Times(now=utc(i["now"]), key_time=utc(i["key_time"]))
    trust = load_trust(i["trust"])
    if case["kind"] == "authorization":
        action = ah.Action(**i["action"])
        state = ah.KnownState(revoked=set(i["revoked"]), consumed=set(i["consumed"]))
        ah.verify_authorization(
            i["authorization"]["envelope"],
            i["authorization"]["payload"],
            i["approval"]["envelope"],
            i["approval"]["payload"],
            trust,
            times,
            action,
            state,
        )
        return "ok"
    if case["kind"] == "approval":
        ah.verify_approval(
            i["envelope"], i["payload"], trust, times, ah.Action(**i["action"])
        )
        return "ok"
    ids = ah.revoked_ids(i["envelope"], i["payload"], trust, times, i["tenant"])
    return {"revoked": sorted(ids)}


def check(case: dict) -> None:
    expect = case["expect"]
    try:
        got = run(case)
    except ah.AuthRefused as exc:
        got = f"refused: {exc}"
        if (
            isinstance(expect, dict)
            and "refuse_contains" in expect
            and expect["refuse_contains"] in str(exc)
        ):
            return
        raise SystemExit(f"{case['name']}: expected {expect}, reference said {got}")
    if expect == "ok" and got == "ok":
        return
    if isinstance(expect, dict) and "revoked" in expect and got == expect:
        return
    raise SystemExit(f"{case['name']}: expected {expect}, reference said {got}")


def main() -> None:
    cases = build_cases()
    for c in cases:
        check(c)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    doc = {"schema": SCHEMA, "generator": "python", "cases": cases}
    OUT.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(
        f"wrote {len(cases)} cases to {OUT.relative_to(ROOT)}; the reference agrees with every expectation"
    )


if __name__ == "__main__":
    main()
