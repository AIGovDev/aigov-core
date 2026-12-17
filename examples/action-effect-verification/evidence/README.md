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

**Sigstore candidate:** `python sigstore_candidate.py --self-test`; `python sigstore_candidate.py --case mismatch`. The in-toto subject is the approved digest, not a claim about what is running. The fake image and custom predicate URI are placeholders. The candidate itself is unsigned. The file-level smoke below signs only a synthetic statement and does not write to a registry or change cluster policy. The separate hosted smoke uses a disposable loopback registry. Production use would require an authorized registry, a distinct trusted observer identity, and match/mismatch/unknown tests against sanitized artifacts. [Sigstore verification](https://docs.sigstore.dev/cosign/verifying/attestation/). Post-deploy evidence cannot authorize that same deployment in advance. Verify digest semantics and platform explicitly: a manifest is not interchangeable with an OCI index or a config digest. When the runtime adapter's observation cannot be mapped confidently, classify as UNKNOWN.

**Local Cosign smoke (3.1.6):** `bash verify-cosign-local.sh`. Verifies a DSSE bundle signed with an ephemeral synthetic key against the intended subject digest, and rejects a different subject digest. This narrowly tests file-level interchange; it deliberately uses no transparency log, no trusted production identity, no OCI registry, and no Policy Controller. Do not copy its trust settings into production.

## Kubernetes Policy Controller compatibility boundary

The hosted OCI test exercises Cosign 3.1.6's default Sigstore bundle format with an ephemeral static key. It does not install a Kubernetes admission webhook. [Policy Controller v0.15.1's verifier](https://github.com/sigstore/policy-controller/blob/v0.15.1/pkg/webhook/validator.go#L1259-L1285) requires a keyless authority for `signatureFormat: bundle` and rejects a static-key authority before evaluating the predicate. Passing Cosign verification therefore does not establish Policy Controller compatibility for this artifact.

Two separate tests would answer different questions:

- **Legacy format, static key:** Create a separate synthetic legacy-format attestation (`--new-bundle-format=false`) in a disposable registry. Configure a `ClusterImagePolicy` for the expected predicate type, with the ephemeral public key and no public log configured. A pinned upstream `policy-tester` run checks policy evaluation only; a server-side dry run in a disposable Kubernetes cluster with the installed webhook and an opted-in namespace additionally checks admission. Use separate image digests for controls, so one valid attestation cannot satisfy a different test case. Require the signed MATCH case to pass and the correctly signed MISMATCH/UNKNOWN, unsigned, and wrong-key cases to fail for their respective reasons. This would establish compatibility of the legacy transport, not of the current keyed bundle.
- **Bundle format, keyless:** To test the newer format separately, use an authorized private Sigstore setup, bind the ephemeral signing issuer and subject to the configured private trust root, and exercise the same synthetic controls through the installed webhook. That would validate the tested keyless path, not static-key bundle support or production trust.

Neither controller test has been run here. Any predicate-based admission example must use already-available evidence for the request under review. The post-deploy observation in this example is not evidence that can authorize the same deployment in advance.
