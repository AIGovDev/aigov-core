# Cryptographic Trust Layer: envelope and trust-file format (v2)

Status: reference format for PR 1.1 (Python reference and shared vectors). Rust port follows in PR 1.2.
Design decisions: `docs/security/CRYPTOGRAPHIC_TRUST_LAYER.md` section 0. Roadmap: `docs/security/POST_QUANTUM_MIGRATION_ROADMAP.md`.

This format does not change any existing artifact. Legacy policy, audit export and hybrid export signatures keep their
formats and verifiers. The new envelope is a separate schema (`aigov.signed.v2`).

## 1. Envelope

A JSON object with exactly these fields. Any other field is refused (`malformed`).

| Field | Rule |
|---|---|
| `schema` | `"aigov.signed.v2"` |
| `profile` | a key of the registry `profiles` (only `"hybrid-v1"` in v2) |
| `purpose` | a key of the registry `purposes` |
| `domain` | must equal the registry domain of `purpose` (a NUL-terminated ASCII-or-UTF-8 prefix) |
| `issuer_id` | string, a key of the trust file |
| `signer` | string, 1 to 256 printable ASCII characters |
| `created_at_utc` | canonical UTC `YYYY-MM-DDTHH:MM:SSZ`, ASCII digits, no leap second |
| `expires_at_utc` | `null` or a canonical timestamp strictly after `created_at_utc` |
| `policy_bundle_digest_sha256` | required (64 lowercase hex) for `policy_bundle`; `null` otherwise, or a digest the verifier must match |
| `payload_digest_sha256` | SHA-256 of the canonical JSON of the payload (64 lowercase hex) |
| `kid_ed25519`, `kid_ml_dsa_65` | SHA-256 of the raw public key (64 lowercase hex) |
| `signatures` | object with exactly the signature names of the profile |

For `hybrid-v1` the signatures object has exactly `ed25519` and `ml_dsa_65`. Both are standard base64 with canonical
padding; the decoded lengths are 64 and 3309 bytes.

## 2. Signed message

Both signatures cover the same message:

    message = domain_bytes || canonical_json(envelope without the "signatures" field)

`domain_bytes` is the purpose's registry domain. Canonical JSON follows `docs/security/CRYPTOGRAPHIC_INVENTORY.md`
(sorted keys, compact separators, UTF-8). Payload numbers follow the export rules: no floating-point values, and
integers in [-2^63, 2^64-1].

The domain is part of the signed bytes, so a signature for one purpose never verifies for another.

## 3. Profiles and purposes

Both are fixed registry constants, shipped as `contracts/crypto-trust/registry.json`. Each implementation embeds them,
and a test fails if the embedded copy differs from the JSON contract. A profile is immutable: changing its meaning
requires a new profile name.

Purposes in v2: `policy_bundle`, `audit_export`, `hybrid_audit_export`, `ledger_checkpoint`, `evidence_manifest`,
`execution_authorization`, `ledger_anchor` (Phase 3 witness anchors, `docs/security/LEDGER_ANCHORING_THREAT_MODEL.md`), and
`registry_snapshot` (Phase 3 signed historical registry snapshots, `rust/src/registry_snapshot.rs`). The hybrid audit export keeps its existing domain `AIGOV-HYBRID-AUDIT-EXPORT-V1` so that
existing evidence stays verifiable.

## 4. Trust file (`aigov.crypto_trust.v2`)

    {
      "schema": "aigov.crypto_trust.v2",
      "issuers": [
        {
          "issuer_id": "operator-a",
          "keys": [
            {
              "profile": "hybrid-v1",
              "ed25519_public_key_base64": "...",
              "ml_dsa_65_public_key_base64": "...",
              "purposes": ["policy_bundle"],
              "active_from_utc": "2030-01-01T00:00:00Z",
              "active_until_utc": null,
              "revoked_at_utc": null
            }
          ]
        }
      ]
    }

Rules, all enforced at load time:

- Exactly these fields at every level. Unknown fields are refused.
- `profile` must be a registry profile. An unknown profile is refused (`unknown_profile`).
- Every entry of `purposes` must be a registry purpose (`unknown_purpose`). Duplicates are refused.
- Public keys must decode to the profile's sizes in canonical base64.
- Within an issuer, no two keys may share an Ed25519 public key or an ML-DSA-65 public key. Identity must be
  unambiguous (`malformed` otherwise).
- Issuers are operator-defined. The layer requires no central AIGov trust service (design decision 3).

## 5. Verification order

`verify_envelope` returns a verdict. The first failing check is the reason. Every required signature is checked;
a valid Ed25519 signature alone is never accepted.

1. Structure: exact fields, `schema`, `signatures` is an object.
2. Profile: registry profile (`unknown_profile`) and in the caller's allowed set (`profile_not_allowed`).
3. Purpose and domain: registry purpose (`unknown_purpose`), domain equals the purpose domain (`domain_mismatch`).
4. Canonical values: timestamps, digests, kids. A malformed value stops with `malformed`.
5. Time: `created_at_utc` not after verification time (`not_yet_valid`); `expires_at_utc` after verification time
   (`signature_expired`).
6. Bundle binding: a bound digest must equal the caller's policy bundle digest (`policy_digest_mismatch`).
7. Payload binding: payload digest equals SHA-256 of the canonical payload (`payload_digest_mismatch`).
8. Issuer and key: issuer known (`unknown_issuer`); a key pair matching both kids (`kid_mismatch`); the key is scoped
   to the purpose (`no_key_for_purpose`); and the key window is evaluated at the key time: `key_time` when the verifier
   supplies one, otherwise `created_at_utc`. Not yet active (`key_not_yet_active`), expired (`key_expired`), or revoked
   (`key_revoked`) at that time. A runtime verifier always supplies its own clock as the key time, because
   `created_at_utc` is signer-supplied and cannot establish that a key was valid, or unrevoked, when the envelope is
   used. Historical verification supplies the time the envelope was anchored by a trusted source, never the claimed
   creation time.
9. Signatures: a slot the profile does not define is `malformed`; a missing required slot is `signature_missing`;
   Ed25519 verifies (`ed25519_invalid`); ML-DSA-65 verifies (`ml_dsa_65_invalid`). A partially valid set is never
   accepted.

Verdict `ok` means every check passed.

## 6. Signing

`sign_envelope` signs only with a key pair that is in the trust file for this issuer and profile, scoped to the purpose,
and active and not revoked at signing time. It verifies the produced envelope before returning it. A signer never
produces an envelope that its own verifier refuses.

## 7. Refusal reasons

`ok`, `malformed`, `unknown_profile`, `profile_not_allowed`, `unknown_purpose`, `domain_mismatch`, `unknown_issuer`,
`kid_mismatch`, `no_key_for_purpose`, `key_not_yet_active`, `key_expired`, `key_revoked`, `not_yet_valid`,
`signature_expired`, `payload_digest_mismatch`, `policy_digest_mismatch`, `signature_missing`, `ed25519_invalid`,
`ml_dsa_65_invalid`.

Reason strings are part of the contract. Shared vectors fix the expected reason for each refusal.

## 8. Shared vectors

`contracts/crypto-trust/vectors.json` holds 50 cases: positive cases for every purpose and a second issuer, and one or
more negative cases for every reason above. Keys are derived from public labels; they are test keys only.

The expected verdict of each case is written by hand in `scripts/crypto-trust/generate_vectors.py`. The generator runs
the reference verifier on each case and stops if the result differs. Regeneration is not byte-reproducible because
ML-DSA-65 signing is randomized; the committed file is the authority, and the tests check verdicts, not signature bytes. The Python tests and the Rust suite (PR 1.2) both
check every case.

## 9. Not in this format

- Migration of existing trust configurations (Phase 2, PR 2.1). Existing artifacts are not re-signed.
- Purpose-strict switch for existing verifiers (Phase 2, PR 2.2). Off by default.
- Domain-separated v4 policy and audit domains for legacy artifacts (Phase 2, PR 2.3). The v4 names in the registry are
  for the new envelope only.
- Key rotation procedures and operator key ceremony. Documented separately before Phase 2.
