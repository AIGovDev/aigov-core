# Portable evidence and unsigned Sigstore candidate

**Independent demo bundle review:** `python review_demo_bundle.py ../../signed-audit-export-bundle/demo.valid.zip` (Python 3 + cryptography; tested with 50.0.0). The fixture triplet comes from [AIGov Core's public signed-export example](https://github.com/AIGovDev/aigov-core/tree/6aa8712e0fb775fa71b8bcb113bc33b7ff3a6a83/examples/signed-audit-export-bundle). The compact reviewer checks only the pinned synthetic ZIP and v2 Ed25519 fixture, hashes and negative controls. The demo public key is not a trusted production key. A valid signature does not establish truth or completeness. The expected-verification snapshot isn't a newly observed Rust result.

For complete upstream replay, from that checked-out repo:
```sh
cargo build --locked --manifest-path rust/Cargo.toml --bin verify_audit_export_bundle_once
AIGOV_POLICY_TRUST_ED25519_JSON="$(cat examples/signed-audit-export-bundle/trust-demo.json)" \
  rust/target/debug/verify_audit_export_bundle_once --json --expected-issuer-id aigov-export-signer \
  examples/signed-audit-export-bundle/demo.valid.zip
```
Not run here; cargo unavailable.

**Sigstore candidate:** `python sigstore_candidate.py --self-test`; `python sigstore_candidate.py --case mismatch`. The in-toto subject is the approved digest, not a claim about what is running. The fake image and custom predicate URI are placeholders. The candidate itself is unsigned. The local smoke below signs only a synthetic statement and performs no registry writes or cluster policy changes. Actual interoperability requires Cosign and an authorized disposable registry, a distinct trusted observer identity, and match/mismatch/unknown acceptance tests against sanitized artifacts. [Sigstore verification](https://docs.sigstore.dev/cosign/verifying/attestation/). Post-deploy evidence cannot authorize that same deployment in advance. Verify digest semantics and platform explicitly: a manifest is not interchangeable with an OCI index or a config digest. When the runtime adapter's observation cannot be mapped confidently, classify as UNKNOWN.

**Local Cosign smoke (3.1.6):** `bash verify-cosign-local.sh`. Verifies a DSSE bundle signed with an ephemeral synthetic key against the intended subject digest, and rejects a different subject digest. This narrowly tests file-level interchange; it deliberately uses no transparency log, no trusted production identity, no OCI registry, and no Policy Controller. Do not copy its trust settings into production.
