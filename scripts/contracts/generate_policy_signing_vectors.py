# Generates contracts/policy-signing/vectors.json from the canonical verifier.
# Run from the repository root with the Core Python environment installed:
#   python scripts/contracts/generate_policy_signing_vectors.py contracts/policy-signing/vectors.json
"""Generate policy-signature cross-check vectors using the CANONICAL Core implementation.

Each vector: a trust configuration, a policy document with one v1 signature record
(the only format Compliance Engine verifies), and the outcome that Core's
verify_policy_bundle_ed25519 produces. Times are chosen far from the run date so the
outcomes do not depend on when the tests run.
"""
import base64, copy, json, sys
from nacl.signing import SigningKey
from aigov_py import policy_bundle_signing as core
from aigov_py.policy_bundle_signing import key_id_for_public_key, policy_payload_digest_sha256_hex

def keypair(seed_byte):
    sk = SigningKey(bytes([seed_byte]) * 32)
    pk = sk.verify_key.encode()
    return sk, base64.b64encode(pk).decode(), key_id_for_public_key(pk)

def policy(issuer="issuer1"):
    return {
        "schema": "aigov.policy.v1", "policy_id": "p1", "version": "1",
        "created_at_utc": "2026-01-01T00:00:00Z",
        "issuer": {"issuer_id": issuer, "display_name": "Issuer"},
        "selectors": {"tenants": ["*"], "environments": ["dev"]}, "inherits": [],
        "ingest_rules": {"unknown_event_types": {"behavior": "reject"}, "event_types": {}},
        "verdict_rules": {"required_evidence_codes": [], "invalid_conditions": []},
        "signatures": [],
    }

def sign_v1(doc, sk, signer="tester", expires=None):
    digest = policy_payload_digest_sha256_hex(doc)
    sig = base64.b64encode(sk.sign(digest.encode("utf-8")).signature).decode("ascii")
    doc = copy.deepcopy(doc)
    doc["signatures"].append({
        "kind": "ed25519", "signer": signer, "created_at_utc": "2026-01-01T00:00:00Z",
        "expires_at_utc": expires, "payload_digest_sha256": digest,
        "signature": {"encoding": "base64", "value": sig}, "sigstore": None,
    })
    return doc

vectors = []
def add(name, description, trust, doc, note=""):
    try:
        core.verify_policy_bundle_ed25519(doc, trust=core.load_trust_from_env_json(json.dumps(trust)))
        outcome, reason = "accept", ""
    except ValueError as e:
        outcome, reason = "refuse", str(e)
    vectors.append({"name": name, "description": description, "trust": trust, "policy": doc,
                    "core_outcome": outcome, "core_reason": reason, "note": note})

skA, pkA, kidA = keypair(0x11)
skB, pkB, kidB = keypair(0x22)
base = policy()

add("valid_no_limit", "Signature by a trusted key; no revocation list, no active-period limit.",
    [{"issuer_id": "issuer1", "pubkeys_base64": [pkA]}], sign_v1(base, skA))

add("revoked_key", "Signature by a key listed in revoked_keys must be refused.",
    [{"issuer_id": "issuer1", "pubkeys_base64": [pkA],
      "revoked_keys": [{"kid": kidA, "revoked_at_utc": "2026-01-02T00:00:00Z"}]}],
    sign_v1(base, skA))

add("revoked_one_of_two_refused", "Signature by the revoked key must not fall back to the other trusted key.",
    [{"issuer_id": "issuer1", "pubkeys_base64": [pkA, pkB],
      "revoked_keys": [{"kid": kidA, "revoked_at_utc": "2026-01-02T00:00:00Z"}]}],
    sign_v1(base, skA))

add("revoked_one_of_two_other_key_valid", "Signature by the non-revoked key of the same issuer is accepted.",
    [{"issuer_id": "issuer1", "pubkeys_base64": [pkA, pkB],
      "revoked_keys": [{"kid": kidA, "revoked_at_utc": "2026-01-02T00:00:00Z"}]}],
    sign_v1(base, skB))

add("legacy_record_with_past_expiry", "v1 record carrying an expiry in the past. Core refuses any expiry on v1.",
    [{"issuer_id": "issuer1", "pubkeys_base64": [pkA]}], sign_v1(base, skA, expires="2000-01-01T00:00:00Z"))

add("legacy_record_with_future_expiry", "v1 record carrying a far-future expiry. Core still refuses it: v1 cannot carry expiry.",
    [{"issuer_id": "issuer1", "pubkeys_base64": [pkA]}], sign_v1(base, skA, expires="2099-01-01T00:00:00Z"))

add("window_not_yet_active", "Key activation in the future with a max-age limit: not yet usable.",
    [{"issuer_id": "issuer1", "pubkeys_base64": [pkA], "max_active_signing_key_days": 30,
      "key_activations": [{"kid": kidA, "activated_at_utc": "2099-01-01T00:00:00Z"}]}],
    sign_v1(base, skA))

add("window_max_age_exceeded", "Key activated long ago with a 30-day limit: no longer usable.",
    [{"issuer_id": "issuer1", "pubkeys_base64": [pkA], "max_active_signing_key_days": 30,
      "key_activations": [{"kid": kidA, "activated_at_utc": "2000-01-01T00:00:00Z"}]}],
    sign_v1(base, skA))

add("window_active", "Key activated long ago with a very large limit: within its active period.",
    [{"issuer_id": "issuer1", "pubkeys_base64": [pkA], "max_active_signing_key_days": 100000,
      "key_activations": [{"kid": kidA, "activated_at_utc": "2000-01-01T00:00:00Z"}]}],
    sign_v1(base, skA))

add("window_limit_without_activation_record", "A max-age limit is configured but the key has no activation record.",
    [{"issuer_id": "issuer1", "pubkeys_base64": [pkA], "max_active_signing_key_days": 30}],
    sign_v1(base, skA))

add("tampered_policy", "Policy changed after signing: digest mismatch.",
    [{"issuer_id": "issuer1", "pubkeys_base64": [pkA]}],
    dict(sign_v1(base, skA), selectors={"tenants": ["other"], "environments": ["dev"]}))

add("no_trust", "No trusted keys for the issuer.", [], sign_v1(base, skA))

json.dump({"generated_by": "Core aigov_py.policy_bundle_signing (canonical)", "vectors": vectors},
          open(sys.argv[1], "w"), indent=2, ensure_ascii=False)
for v in vectors: print(f"{v['core_outcome']:7s} {v['name']}  {v['core_reason'][:70]}")
