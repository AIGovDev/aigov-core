# Hybrid audit-export signatures

The offline, opt-in `aigov.hybrid-audit-export.v1` envelope requires an Ed25519 signature and an ML-DSA-65 signature. Both sign the same domain-separated canonical JSON metadata, including the export document digest, issuer, signer, claimed creation and expiry times, and both public-key identifiers. Key identifiers are SHA-256 of raw public keys. The digest excludes the export's legacy `signatures` array. The verifier checks the export's structural integrity and both signatures against a separately provisioned trust record.

This format is separate from the legacy v3 policy and export signatures. Existing verifiers do not verify the hybrid envelope. Applications requiring hybrid protection must call the hybrid verifier and reject missing or invalid envelopes. The verifier never falls back to a legacy signature.

## Offline use

Build the Rust CLI from the repository root with `cargo build --locked --manifest-path rust/Cargo.toml --bin hybrid_export_once`. The commands below assume a private working directory and an existing valid export JSON. Use current UTC values for the timestamps.

```bash
CLI=rust/target/debug/hybrid_export_once
CREATED_UTC=$(date -u +%Y-%m-%dT%H:%M:%SZ)
"$CLI" keygen issuer-1 2026-01-01T00:00:00Z ed.seed ml.seed trust.json
"$CLI" sign export.json trust.json signer-1 "$CREATED_UTC" - ed.seed ml.seed hybrid.json
"$CLI" verify export.json hybrid.json trust.json
```

The Python equivalent is `python -m aigov_py.hybrid_export` with the same arguments. Install the `pqc` extra to enable it. The Python cryptography backend must support ML-DSA-65.

## Trust and operations

Provision the public trust record over an authenticated channel independently of the export. Never accept a trust record supplied by an untrusted sender. The record specifies the issuer, both public keys, the activation window and revocation status. Verification checks the current window and refuses revoked keys. Expiry is optional. Creation time is a signed claim, not a trusted timestamp.

Generate independent seeds, restrict access to the private files and keep them out of source control. Rotate both keys by provisioning a new pair and distributing its trust record before switching signers. Revoke a compromised pair in every verifier's trusted configuration. The CLI uses local files for offline operation. Production key custody, distribution and incident response remain operator responsibilities.

This implementation covers detached audit exports. It does not provide post-quantum TLS, key exchange, policy signatures, historical timestamp assurance or an independent cryptographic certification. A rollback to a legacy-only verifier removes hybrid protection and requires an explicit operator decision.
