# Runbook: TSA trust roots and checkpoint key rotation / revocation

Audience: the operator who runs AIGov Core. This describes what the code does and what a human must decide. It does not choose a timestamp provider, a trust root, a rotation schedule, or an owner. Those are operator decisions.

## A. Trusted timestamps (RFC 3161)

### What the code verifies
- A signature record may carry `timestamp: {type: "rfc3161", token_base64, nonce}`.
- The token must be a TimeStampResp over the SHA-256 of the raw signature value, with the stored nonce.
- Verification runs `openssl ts -verify` (Python `aigov_py.rfc3161`, Rust `aigov_audit::rfc3161`) against a CA file **you** configure. OpenSSL checks the TSA signature, the chain to that CA, the timeStamping purpose, the imprint, and the nonce.
- Only then is `genTime` used as a verified signing time. A signer's `created_at_utc` is never used as one.

### Decisions the operator must make
1. **Which TSA.** The repository does not name one. Choose a provider that issues RFC 3161 tokens under a documented policy.
2. **Which trust root.** Obtain the TSA's CA chain from the provider through a channel you trust. Store it as a PEM file you control. Record who approved it and when.
3. **Where the file lives.** Pass the path to the verifier explicitly (`ca_file`, and `untrusted_file` for intermediates). There is no environment default and no bundled root.
4. **Which endpoint.** Only `https://` is accepted by `request_timestamp`. Plain HTTP is refused in code.

### Steps
1. Obtain the CA chain (root and any intermediates) from the provider. Verify its fingerprint through a second channel.
2. Put the root in one PEM file and intermediates in another if needed. Restrict read access to the service account that runs verification.
3. Create a test token for a throwaway signature and verify it with `openssl ts -verify -in <token.tsr> -queryfile <query.tsq> -CAfile <root.pem>` before any production use. Expect `Verification: OK`.
4. Attach tokens to records only after the verification above passes for the provider.
5. To rotate the TSA's signing certificate: the provider issues a new signing certificate under the same CA. No change is needed if the CA chain still verifies it. If the CA changes, add the new root alongside the old one only when the operator decides both must be accepted.

### Expired TSA certificates (checked, with a limit)
- A token is verified with the TSA certificate and chain checked **at its genTime** (`openssl ts -verify -attime`), not at the current time. Checked in both Python and Rust with a locally generated certificate whose validity ended seconds after the token was issued: the plain check fails with "certificate has expired"; the genTime check passes (`python/tests/test_rfc3161_timestamps.py`, `rust/tests/rfc3161_vectors_and_tsa.rs`).
- A token whose TSA certificate was not yet valid at its genTime is refused.
- genTime is read from the TSA-signed TSTInfo, and the CMS signature is verified with that time. A different time cannot be substituted without breaking the signature.
- **Policy OID (optional, operator-configured).** If you set an expected TSA policy OID, the TSTInfo policy must equal it, otherwise the token is `rejected`. If you do not set one, the policy is `not_configured` and the time is at most `partially_verified`. Nothing claims a policy was verified unless you configured it.
- **Revocation is implemented only through CRLs.** OCSP is not implemented, and no OCSP responder, response-signing rule, or trust source is chosen by the code. The revocation path is:
  - **TSA certificate revocation (optional, operator-supplied PEM CRLs).** Pass the CRL files you trust for the TSA's CA. Each CRL must verify against the configured CA. A CRL covers genTime only if its `Last Update` is at or after genTime. A serial listed with a revocation date at or before genTime means `rejected`. Missing, unverifiable, or non-covering CRLs mean revocation is `unknown`, and the time is at most `partially_verified`. OCSP is not implemented.
- **Who supplies the CRLs and the expected policy** is an operator decision. The code does not choose a source.

### Statuses to expect
- `signature_valid_time_verified`: token verified, policy matched, TSA certificate not revoked at genTime. The only fully verified time.
- `signature_valid_time_partially_verified`: token verified, but the policy is not configured or the revocation state is unknown. Usable, but not fully verified.
- `timestamp_rejected`: token verified, but the TSA certificate was revoked at genTime or the policy did not match. No time is established.
- `signed_after_revocation`, `signed_outside_active_period`: derived from a verified or partially verified token only.
- `signature_valid_time_unverified`: no token, or the token did not verify. The signing time is not established.

## B. Checkpoint attestation keys (rotation and revocation)

### What the code does
`scripts/checkpoint_attestation.py` maps `(issuer, tenant)` to one hex key (legacy) or to a list of entries `{public_key_hex, activated_at_utc?, revoked_at_utc?}`. The kid is the SHA-256 of the public key and selects the key. Several keys without a kid are refused.

### Decisions the operator must make
- **Who rotates, and how often.** The repository has no schedule and no owner. Record both.
- **How long an old key overlaps.** The code allows any overlap; the length is a policy choice.
- **When a key is revoked, and whether historical checkpoints signed by it stay trusted.** Revocation refuses the key live. Archival reports it as `key_revoked_time_unverified`. The statement carries no time, so the code cannot prove a checkpoint predates a compromise.

### Procedure
1. **Introduce a new key:** generate it outside the repository (private key never committed), publish its public key, and add an entry next to the old one. Both verify during the overlap.
2. **Switch signing:** start signing with the new key. Keep the old entry listed.
3. **Retire the old key:** after the overlap the operator decides, remove its entry. Checkpoints signed only by it then fail verification with "no trusted key".
4. **Revoke a key** (suspected compromise): add `revoked_at_utc` to its entry. Live verification refuses it at once. Decide, and record, whether earlier checkpoints from that key must be re-verified by another means. The code does not decide this.

### What is not implemented
- No automatic rotation, no key generation, no key storage. Private keys are the operator's responsibility (for example a KMS). No KMS adapter for checkpoint attestation is in this repository. (An earlier revision named `scripts/ledger/checkpoint_kms.py`; that file is not on `staging`, so the reference was removed.) Where the private key lives is an operator decision.
- No time-based claim about checkpoints. Adding one would require an external timestamp (section A).

## C. Core policy keys (for reference)
Policy and export signing keys use `max_active_signing_key_days`, `key_activations`, and `revoked_keys` in `AIGOV_POLICY_TRUST_ED25519_JSON`. The operator writes `activated_at_utc`; the signer cannot change it. The procedure mirrors section B. See `docs/security/crypto-agility-and-pqc-plan.md`, section 3.

## D. What this runbook does not cover
- Production values of the trust configuration and TSA endpoints (not in the repository).
- TLS termination and database `sslmode` (platform configuration, not in the repository).
- Post-quantum algorithms beyond the opt-in hybrid audit-export envelope. That envelope (Ed25519 plus ML-DSA-65) has its own trust, activation and revocation procedure in `hybrid-audit-export.md`. No other surface is post-quantum. See the plan document.
