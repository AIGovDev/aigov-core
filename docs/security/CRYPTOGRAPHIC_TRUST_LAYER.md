# Cryptographic Trust Layer (design)

Status: **[APPROVED DESIGN, implementation in phases]**. The four architectural decisions in section 0 were approved on 2026-12-19. Implementation is split into the PRs described in `POST_QUANTUM_MIGRATION_ROADMAP.md`. Sections marked [PROPOSED] are not yet implemented. Companion documents: `CRYPTOGRAPHIC_INVENTORY.md` (what exists), `POST_QUANTUM_MIGRATION_ROADMAP.md` (phases and acceptance criteria), `CRYPTOGRAPHIC_THREAT_MODEL.md` (threats and mitigations).

Baseline: `origin/staging` at `695a0482`.

## 0. Approved decisions (2026-12-19)

1. **Envelope.** A canonical, versioned, domain-separated signature envelope binds the **policy bundle digest** and every security-relevant metadata field (purpose, profile, issuer, key identifiers, creation and expiry times, payload digest).
2. **Algorithms.** ML-DSA-65 is the **only** post-quantum signature algorithm for the initial release. Algorithm agility is preserved: the profile identifier, not the code path, selects the algorithms, so another algorithm can be added later as a new profile without changing the envelope format.
3. **Trust roots and anchors.** Trust-version anchors are controlled by deployment operators through **independently configured trust roots**. No mandatory centralized AIGov trust service is introduced. Each deployment supplies its own roots and anchor storage.
4. **Legacy trust configuration.** Legacy trust configurations require **explicit migration**. Historical verification is preserved. A verifier never falls back silently from a new profile to a legacy format, or from a purpose-scoped configuration to an unscoped one.

## 1. Problem

Signature verification is implemented separately for each artifact type, in each language:

| Artifact | Rust verifier | Python verifier | Domain prefix | Purpose check |
|---|---|---|---|---|
| Policy bundle v1–v3 | `policy_signing.rs` `check_policy_record_crypto` | `policy_bundle_signing.py` | none (bare digest) | none (shared trust config) |
| Audit export v1–v3 | `audit_export_signing.rs` | `audit_export_signing.py` | none (bare digest) | none (shared trust config) |
| Hybrid audit export | `hybrid_export_signing.rs` | `hybrid_export.py` | `AIGOV-HYBRID-AUDIT-EXPORT-V1\0` | per trust record |
| Key-registry operations | `key_registry.rs` `verify_log` | `trusted/keys.py` | `aigov.key_op.v2\0` | registry purpose |
| Execution authorization | `execution_authorization.rs` `verify_signature` | `trusted/authorization.py` | `aigov.execution_authorization.v1\0` | registry purpose |
| Reconciliation | none in Rust | `trusted/reconcile.py` | `aigov.reconciliation.v1\0` | registry purpose |
| Fencing token | none in Rust | `fencing_authority.py` | `AUTHORIZATION_DOMAIN` | pinned key |

The same algorithm and the same canonicalization rules are re-implemented in each place. Recent work (PR #589, merged) showed what happens when they drift: timestamp and integer rules differed, and the Rust verifier refused records that Python had signed. The goal of this layer is that **each rule is written once per language, behind one API, and every artifact type goes through that API**.

## 2. Principles

1. **Reuse, do not duplicate primitives.** The layer calls the existing Ed25519 implementations (`ed25519-dalek` 3.0.0 `verify_strict` in Rust, `PyNaCl` 1.6.2 in Python) and the existing ML-DSA-65 implementations (`aws-lc-rs` 1.19.0 in Rust, `cryptography` 51.0.1 in Python, as already used by `hybrid_export_signing.rs` and `hybrid_export.py`). It contains no arithmetic, no hash function, and no curve code of its own.
2. **Strict verification.** Unknown fields, unknown profiles, unknown algorithms, non-canonical encodings, and missing purposes are refused. There is no "try the next key" search in the new profiles (the trial search of legacy v1/v2 remains only for those formats).
3. **Explicit domain separation.** Every signed message starts with a registry domain string that names the artifact type and the profile version. The registry is one table, compiled into both languages and checked by shared vectors.
4. **Purpose is bound to the key.** A trust record names the purposes for which its key may sign. A verdict fails if the purpose of the artifact is not in the key's purpose set.
5. **Profiles are versioned and immutable.** A profile id (for example `hybrid-v1`) fixes the algorithms, the domain rules, the digest rules and the required signature set. A profile is never edited; a change is a new profile.
6. **No algorithm negotiation and no fallback.** The envelope names one profile. A verifier accepts only the profiles in its policy. A hybrid profile requires both signatures; there is no path that accepts only the classical part.
7. **Historical evidence is preserved.** Existing records keep their existing formats and verifiers. New evidence wraps existing artifacts by digest rather than rewriting them (section 7).

## 3. Components

### 3.1 Domain and profile registry [PROPOSED]

One table, in `contracts/crypto-trust/registry.json`, loaded by both implementations and checked by a test that fails if the Rust and Python constants differ.

| Domain | Purpose | Profiles | Notes |
|---|---|---|---|
| `AIGOV-HYBRID-AUDIT-EXPORT-V1\0` | `audit_export` | `hybrid-v1` | exists today (hybrid envelope) |
| `aigov.policy_bundle.v4\0` | `policy_bundle` | `hybrid-v1` | new; v1–v3 keep their bare-digest messages |
| `aigov.audit_export.v4\0` | `audit_export` | `hybrid-v1` | new |
| `aigov.ledger_checkpoint.v1\0` | `ledger_checkpoint` | `classical-v1`, `hybrid-v1` | new |
| `aigov.evidence_manifest.v1\0` | `evidence_manifest` | `hybrid-v1` | new |
| `aigov.execution_authorization.v2\0` | `execution_authorization` | `hybrid-v1` | new; v1 keeps its prefix |

The purpose string is part of the domain, so a message for one purpose cannot be a valid message for another, even under the same key.

### 3.2 Envelope [PROPOSED]

```
{
  "schema": "aigov.signed.v2",
  "profile": "hybrid-v1",
  "domain": "aigov.policy_bundle.v4",          // must match the registry entry for the purpose
  "issuer_id": "...",
  "purpose": "policy_bundle",
  "policy_bundle_digest_sha256": "...",         // present for policy_bundle; SHA-256 of canonical JSON of the bundle (decision 1)
  "payload_digest_sha256": "...",               // SHA-256 of canonical JSON of the payload
  "created_at_utc": "YYYY-MM-DDTHH:MM:SSZ",
  "expires_at_utc": "YYYY-MM-DDTHH:MM:SSZ" | null,
  "kid": {"ed25519": "<hex>", "ml_dsa_65": "<hex>"},
  "signatures": {"ed25519": "<base64>", "ml_dsa_65": "<base64>"}
}
```

- **Signed message:** `domain || canonical_json(envelope without "signatures")`. Both signatures cover the same bytes. This follows the existing hybrid construction, which is already tested in both directions.
- **Key identifiers:** `kid = SHA-256(raw public key)`, recomputed by the verifier. The envelope never carries key material.
- **Binding:** the signed message covers `policy_bundle_digest_sha256` (when present), `payload_digest_sha256`, and every other field of the envelope except `signatures`. Changing any of them invalidates both signatures.
- **Canonical JSON:** the rules now shared by both languages. Sorted keys, compact separators, ASCII timestamps in the exact `YYYY-MM-DDTHH:MM:SSZ` form, integers within `[-2^63, 2^64-1]`, no floating-point numbers.

### 3.3 Verifier [PROPOSED]

Signature `verify(envelope, trust_view, policy, now) -> Verdict`, identical in both languages. Steps, in order, each failing closed with a named reason:

1. Parse with a strict schema. Reject unknown fields and wrong types.
2. Check `profile` against `policy.allowed_profiles`. Reject unknown profiles.
3. Check `domain` against the registry for `purpose`. Reject a mismatch.
4. Look up the trust record for `issuer_id`. Require every `kid` to match a record that includes `purpose` in its purpose set and whose `profile` is the envelope profile.
5. Check the trust window: `active_from_utc <= now`, `now < active_until_utc` if present, and no revocation effective at or before `now`.
6. Check `created_at_utc <= now` and `expires_at_utc > now` if present.
7. Recompute `payload_digest_sha256` from the payload. Reject a mismatch.
8. Recompute the signed message and verify **every** signature the profile requires (both for `hybrid-v1`), with the strict variant of each algorithm.
9. Return `Verified` only if all steps passed. The verdict records the profile, purpose, issuer, kids, and the trust version used.

### 3.4 Trust view and revocation [PROPOSED]

- Each issuer has an ordered list of **key records**: `kid`, `algorithm`, `public_key`, `purposes`, `profile`, `active_from_utc`, `active_until_utc`, `revoked_at_utc` (optional).
- A hybrid key pair is rotated and revoked as a unit: a `hybrid-v1` record holds both kids, and it is valid only if both algorithms are active.
- Revocation has an effective time. A verifier that has a trusted time (an anchored event or a verified TSA timestamp) refuses signatures created at or after the effective time. A verifier without a trusted time refuses the key entirely. The current code uses the boolean form only (`revoked` in `hybrid_export_signing.rs` line 85); the effective-time form is new.
- **Operator-controlled roots (decision 3).** The trust view is loaded from a file or environment that the deployment operator supplies, signed by that operator's own root. The anchor for trust versions is stored in the operator's own database through the existing anchor pattern. Nothing in this design requires a service operated by AIGov.
- The trust view is **versioned**. Each version is anchored in PostgreSQL through the existing registry anchor (`AnchorState`, `key_registry.rs` line 248), so that historical verification can select the trust version that was in force at a given anchored sequence (section 7).

### 3.5 Signing [PROPOSED]

- Signers take a seed or a handle from a `KeyProvider` interface. Today the seed comes from an environment variable or a file (inventory section 2.5). The interface is the only new surface; the first implementation is the current local-seed behaviour, so nothing changes operationally.
- The interface must not expose seed bytes to callers. Python already keeps the seed inside `LocalEd25519Signer` (`trusted/signers.py` line 64).
- Hybrid signing signs the message with both primitives and verifies its own output before returning (as `sign_hybrid_export` does today, `hybrid_export_signing.rs` line 153).

## 4. What is reused, and what is new

| Capability | Reused (existing code) | New |
|---|---|---|
| Ed25519 sign and verify | `ed25519-dalek` `verify_strict`; `PyNaCl` `VerifyKey`/`SigningKey` | the envelope and profile wrapper only |
| ML-DSA-65 sign and verify | `aws-lc-rs` `PqdsaKeyPair`/`UnparsedPublicKey` (`hybrid_export_signing.rs` lines 4–6, 200); `cryptography` `MLDSA65PrivateKey`/`MLDSA65PublicKey` (`hybrid_export.py` lines 20–23) | none |
| Domain-separated message construction | `metadata_message` (`hybrid_export_signing.rs` line 52); `_message` (`hybrid_export.py` line 124); `DOMAINS` (`trusted/keys.py` line 74) | a single registry (section 3.1) |
| Canonical JSON | `canonical_json_bytes` (`rust/src/canonical_json.rs` line 23); `canonical_bytes` (`python/aigov_py/canonical_json.py` line 22) | a shared rule set with vectors (integer range and ASCII timestamps are already aligned) |
| Trust records and windows | `check_trust` (`hybrid_export_signing.rs` line 83); `enforce_key_window` (`policy_signing.rs` line 138); `TrustEd25519` (Python) | purposes, profiles, effective-time revocation |
| Registry anchoring | `AnchorState`, `check_anchor` (`key_registry.rs` lines 248, 744) | trust-version anchoring for historical verification |

The reuse is deliberate: nothing in the table re-implements a primitive or a hash.

## 5. Prioritisation

Hybrid protection is applied first where a forged signature would change a governance outcome, and where the artifact is long-lived:

1. **Governance policies** (`policy_bundle` v4): a forged policy changes every verdict that uses it.
2. **Ledger checkpoints** (`ledger_checkpoint` v1): they make the chain's history checkable against an external record (section 6 of the roadmap).
3. **Evidence manifests** (`evidence_manifest` v1): they bind the artifacts of a run; they are unsigned today (inventory F-04).
4. **Authorization and approval artifacts** (`execution_authorization` v2): short-lived, but the most consequential per use. The v1 form remains verifiable.
5. **Audit exports** (`audit_export` v4): already hybrid-capable through the existing envelope (opt-in); the v4 profile makes the same protection the default for new exports.

Transport (TLS, section 2.9 of the inventory) is out of this layer. It is handled by a separate, operator-level decision.

## 6. Versioning, backward compatibility and profile lifecycle

- **Existing formats are frozen.** Policy v1–v3, export v1–v3 and the hybrid envelope v1 keep their verifiers and messages, unchanged. Their golden vectors stay in the repository.
- **Explicit migration (decision 4).** A legacy trust configuration (a trust file without purposes or profiles) is migrated by an explicit command that writes a new trust file with purposes and profiles, and records the old file's digest. Verifiers never read the legacy format as the new format, and never widen a purpose set silently.
- **No silent fallback.** A `hybrid-v1` artifact is refused when its signature set is incomplete. A new-profile verifier never accepts a legacy envelope in its place. Reading a legacy artifact requires a verifier mode that names the legacy format explicitly and records that it was used.
- **Profiles are immutable.** A profile id fixes algorithms and rules. A change is a new profile. A retired profile is removed from a policy's allowed set, and historical verification uses an archived verifier build.
- **Producer behaviour during migration.** A producer may write a legacy artifact and a new-profile artifact for the same payload for a stated window. Which one a deployment requires is a policy setting, changed by configuration with a recorded decision.

## 7. Historical evidence

- **Records are never rewritten.** Legacy records keep their hashes and signatures. Migration adds **new** envelopes that bind a legacy artifact by its digest.
- **Re-sealing.** A `hybrid-v1` envelope over `(legacy_record_digest, ledger_head, time)` is written at migration time. The time comes from a TSA timestamp (RFC 3161, existing `rfc3161.rs`) or from an anchored event. The envelope records that it is retroactive.
- **Verification at a historical time.** A verifier that wants the verdict as of time `T` selects the trust version anchored at or before `T` and the TSA-verified time, and refuses keys whose revocation is effective before `T`.
- **Classical-only evidence.** Records signed only with Ed25519 remain verifiable. Their verdict must state that they carry no post-quantum protection. A re-seal with `hybrid-v1` is the way to add it. A re-seal does not make a past forgery impossible: it protects only records whose re-seal was made before a quantum adversary could forge classical signatures.

## 8. Security invariants

Each invariant is checked by a named test (roadmap, Phase 1).

- **I-1** Every signed message begins with exactly one registry domain for its purpose.
- **I-2** A verdict is `Verified` only if every signature required by the profile verified with the strict verifier.
- **I-3** No profile, algorithm or purpose is accepted that is not in the verifier's policy.
- **I-4** A key cannot sign for a purpose outside its record's purpose set.
- **I-5** Rust and Python return identical verdicts (reason codes included) for the same envelope and trust view (shared vectors).
- **I-6** Canonical rules are identical in both languages (shared vectors; PR #589 already enforces this for integers and timestamps).
- **I-7** A failed verification never writes state.

## 9. Decisions taken and remaining questions

Answered by the approved decisions in section 0:

1. `policy_bundle` v4 signs the **envelope**, which binds the bundle digest (decision 1).
2. ML-DSA-65 is the only post-quantum algorithm in the initial release; algorithm agility is through profiles (decision 2).
3. The trust-version anchor is operated by the deployment, with its own trust roots (decision 3).
4. Purpose binding for legacy trust files is applied by explicit migration, not by a default that changes meaning (decision 4).

Still open:

- The exact on-disk format of the migrated trust file (fields and canonical form). It is specified in Phase 1, PR 1.1.
- Whether historical re-sealing (Phase 4) is run by operators or offered as a tool with dry-run output only. Default: tool with dry run; the operator runs it.
