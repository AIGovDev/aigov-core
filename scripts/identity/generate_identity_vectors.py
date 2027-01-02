#!/usr/bin/env python3
"""Generates contracts/identity-assertion/vectors.json and canonical_vectors.json.

Every expectation is written here by hand, then checked against the Python reference before the file is written. The Rust
module reads the same files. The seeds are TEST SEEDS, derived from fixed labels, and are not secrets.
"""
import base64
import hashlib
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from nacl.signing import SigningKey

from aigov_py.canonical_json import canonical_bytes
from aigov_py import identity_assertion as ia

OUT = Path(__file__).resolve().parents[2] / "contracts" / "identity-assertion"
ISSUER = "https://idp.identity-gateway.test"
TENANT = "t1"
TOOL = "model_promoted"
ARGS = "3a6f" * 16
NOW = "2026-12-29T10:01:00Z"


def seed(label: str) -> bytes:
    return hashlib.sha256(("aigov-test-identity-gateway:" + label).encode()).digest()


GW = SigningKey(seed("gw-1"))
OTHER = SigningKey(seed("impostor"))
PK = base64.b64encode(bytes(GW.verify_key)).decode()


def trust(until=None, revoked=None, tenants=(TENANT,), key_id="gw-1", schema=ia.TRUST_SCHEMA):
    return {"schema": schema, "keys": [{
        "key_id": key_id, "issuer": ISSUER, "ed25519_public_key_base64": PK, "tenants": list(tenants),
        "active_from_utc": "2026-01-01T00:00:00Z", "active_until_utc": until, "revoked_at_utc": revoked}]}


def claims(iat="2026-12-29T10:00:00Z", exp="2026-12-29T10:04:00Z", **over):
    c = {"iss": ISSUER, "sub": "alice@example.test", "aud": ia.AUDIENCE, "tenant": TENANT,
         "tool_name": TOOL, "args_binding_hash": ARGS, "iat": iat, "exp": exp}
    c.update(over)
    return c


def sign(c, key=GW, domain=True):
    msg = (ia.DOMAIN if domain else b"") + canonical_bytes(c)
    return base64.b64encode(key.sign(msg).signature).decode()


def assertion(c, key_id="gw-1", key=GW, domain=True, sig=None):
    return {"key_id": key_id, "claims": c, "signature": sig if sig is not None else sign(c, key, domain)}


def case(name, assertion_obj, trust_doc, expected, now=NOW, tenant=TENANT, tool=TOOL, args=ARGS, note=""):
    return {"name": name, "note": note, "trust": trust_doc, "assertion": assertion_obj,
            "now_utc": now, "expect": {"tenant": tenant, "tool": tool, "args_binding_hash": args}, "expected": expected}


def build_cases():
    ok = trust()
    cases = [
        case("valid_assertion_verifies", assertion(claims()), ok, {"result": "verified", "subject": "alice@example.test"}),
        case("valid_within_clock_skew", assertion(claims(iat="2026-12-29T10:01:20Z", exp="2026-12-29T10:05:20Z")), ok,
             {"result": "verified", "subject": "alice@example.test"}, note="iat 20 s ahead, within the 30 s skew"),
        case("non_ascii_subject_verifies", assertion(claims(sub="Zoë Ünïcode")), ok, {"result": "verified", "subject": "Zoë Ünïcode"}),
        case("tampered_subject_fails_signature", dict(assertion(claims()), claims=claims(sub="mallory")), ok, {"result": "refused", "reason": "bad_signature"}),
        case("signed_by_impostor_key", assertion(claims(), key=OTHER), ok, {"result": "refused", "reason": "bad_signature"}),
        case("unknown_key_id", assertion(claims(), key_id="gw-9"), ok, {"result": "refused", "reason": "unknown_key"}),
        case("signature_without_domain_prefix", assertion(claims(), domain=False), ok, {"result": "refused", "reason": "bad_signature"},
             note="domain separation: a signature over the bare canonical claims must not verify"),
        case("signature_over_unsorted_json", assertion(claims(), sig=base64.b64encode(GW.sign(ia.DOMAIN + json.dumps(claims(), separators=(",", ":")).encode()).signature).decode()),
             ok, {"result": "refused", "reason": "bad_signature"}, note="canonical form is key-sorted; insertion order must not be signed"),
        case("short_signature", dict(assertion(claims()), signature=base64.b64encode(b"x" * 63).decode()), ok, {"result": "refused", "reason": "bad_signature"}),
        case("not_base64_signature", dict(assertion(claims()), signature="!!not-base64!!"), ok, {"result": "refused", "reason": "malformed"}),
        case("missing_claims_object", {"key_id": "gw-1", "signature": "AAAA"}, ok, {"result": "refused", "reason": "malformed"}),
        case("wrong_audience", assertion(claims(aud="someone-else")), ok, {"result": "refused", "reason": "audience_mismatch"}),
        case("tenant_claim_differs_from_request", assertion(claims(tenant="t9")), ok, {"result": "refused", "reason": "tenant_mismatch"}),
        case("key_not_authorised_for_tenant", assertion(claims(tenant="t2")), trust(tenants=("t2",)), {"result": "refused", "reason": "key_not_for_tenant"},
             tenant="t1", note="the key is bound to t2; the request is for t1"),
        case("tool_differs", assertion(claims(tool_name="delete_all")), ok, {"result": "refused", "reason": "tool_mismatch"}),
        case("arguments_differ", assertion(claims(args_binding_hash="ffff" * 16)), ok, {"result": "refused", "reason": "arguments_binding_mismatch"}),
        case("lifetime_over_five_minutes", assertion(claims(exp="2026-12-29T10:30:00Z")), ok, {"result": "refused", "reason": "ttl_too_long"}),
        case("expiry_not_after_issue", assertion(claims(iat="2026-12-29T10:04:00Z", exp="2026-12-29T10:04:00Z")), ok,
             {"result": "refused", "reason": "ttl_too_long"}, now="2026-12-29T10:03:00Z"),
        case("expired", assertion(claims()), ok, {"result": "refused", "reason": "expired"}, now="2026-12-29T10:04:00Z"),
        case("issued_too_far_in_future", assertion(claims(iat="2026-12-29T10:10:00Z", exp="2026-12-29T10:14:00Z")), ok,
             {"result": "refused", "reason": "not_yet_valid"}),
        case("leap_second_is_refused", assertion(claims(iat="2026-12-29T10:00:60Z")), ok, {"result": "refused", "reason": "time_format"}),
        case("non_canonical_time_without_z", assertion(claims(iat="2026-12-29T10:00:00+00:00")), ok, {"result": "refused", "reason": "time_format"}),
        case("key_revoked_before_assertion_time", assertion(claims()), trust(revoked="2026-12-29T10:00:30Z"), {"result": "refused", "reason": "key_revoked"}),
        case("key_revoked_after_time_still_verifies", assertion(claims()), trust(revoked="2026-12-29T10:00:30Z"), {"result": "verified", "subject": "alice@example.test"},
             now="2026-12-29T10:00:10Z", note="history is judged at its own time"),
        case("key_expired", assertion(claims()), trust(until="2026-12-29T10:00:45Z"), {"result": "refused", "reason": "key_expired"}),
        case("key_not_yet_active", assertion(claims()), {**ok, "keys": [{**ok["keys"][0], "active_from_utc": "2026-12-30T00:00:00Z"}]},
             {"result": "refused", "reason": "key_not_yet_active"}),
        case("trust_with_wrong_schema", assertion(claims()), trust(schema="aigov.crypto_trust.v3"), {"result": "trust_refused"}),
        case("trust_with_duplicate_key_id", assertion(claims()), {**ok, "keys": ok["keys"] + ok["keys"]}, {"result": "trust_refused"}),
        case("trust_with_no_tenant", assertion(claims()), trust(tenants=()), {"result": "trust_refused"}),
    ]
    return cases


def check_against_reference(c):
    """Runs the reference and returns the observed result in the same shape as the expectation."""
    try:
        trust_obj = ia.GatewayTrust.load(c["trust"])
    except ia.TrustError:
        return {"result": "trust_refused"}
    now = datetime.strptime(c["now_utc"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    try:
        v = ia.verify(c["assertion"], trust_obj, now, tenant=c["expect"]["tenant"], tool=c["expect"]["tool"],
                      args_binding_hash=c["expect"]["args_binding_hash"])
        return {"result": "verified", "subject": v.subject}
    except ia.IdentityRefused as e:
        return {"result": "refused", "reason": e.reason}


CANONICAL = [
    ({"b": 1, "a": {"d": "x", "c": [3, {"z": 1, "y": 2}]}}, '{"a":{"c":[3,{"y":2,"z":1}],"d":"x"},"b":1}'),
    ({"s": "quote\" backslash\\ slash/ tab\t newline\n"}, '{"s":"quote\\" backslash\\\\ slash/ tab\\t newline\\n"}'),
    ({"u": "Zoë ünïcode"}, '{"u":"Zoë ünïcode"}'),
    ({"ctl": "\u0001"}, '{"ctl":"\\u0001"}'),
    ({"n": [True, False, None, 0, -7, 9007199254740993]}, '{"n":[true,false,null,0,-7,9007199254740993]}'),
    ({}, "{}"),
]


def main():
    cases = build_cases()
    failures = []
    for c in cases:
        observed = check_against_reference(c)
        expected = c["expected"]
        if observed != expected:
            failures.append((c["name"], expected, observed))
    for obj, want in CANONICAL:
        got = canonical_bytes(obj).decode("utf-8")
        if got != want:
            failures.append(("canonical:" + want, want, got))
    if failures:
        for f in failures:
            print("MISMATCH", f, file=sys.stderr)
        sys.exit(1)
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "vectors.json").write_text(json.dumps({"schema": "aigov.identity_assertion_vectors.v1", "audience": ia.AUDIENCE,
        "domain": ia.DOMAIN.decode(), "test_seeds": "derived from labels in generate_identity_vectors.py; not secrets",
        "cases": cases}, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (OUT / "canonical_vectors.json").write_text(json.dumps({"schema": "aigov.canonical_json_vectors.v1",
        "cases": [{"input": o, "canonical": w} for o, w in CANONICAL]}, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {len(cases)} verification vectors and {len(CANONICAL)} canonical vectors to {OUT}")


if __name__ == "__main__":
    main()
