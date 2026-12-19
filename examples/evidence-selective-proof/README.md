# Verify one synthetic event without disclosing the other events

This opt-in example adds a **separate Ed25519 attestation** to a signed AIGov
audit export. At issuance the attestor verifies the whole original v1 export
under externally configured source trust and requires v2/v3 document-bound
signatures. The attestor then commits to the source file's event sequence
using a salted Merkle tree and signs the manifest. The recipient checks a
single event and its inclusion path, not the original file or any other
event payload.

This is **not** a selective proof under the original audit-export signature.
The verifier trusts the pinned sidecar signer to have verified and faithfully
committed the source sequence. An untrustworthy sidecar signer can issue
incorrect assertions. Existing schemas and signatures are unchanged; there
is no current-time, revocation, release authorization, live effect or
production-readiness claim by this example. The source verifier does enforce
its normal live trust conditions at issuance.

## Run the synthetic example

Install the Core Python CLI from its reviewed checkout (the existing lockfile
contains PyNaCl). From this example directory run the following; the sample
source keys are only for synthetic data. Issuance uses POSIX private files.

```sh
fixtures=../evidence-interoperability/fixtures
working=$(mktemp -d)
seed="$working/sidecar-seed"
public_key=$(python - "$seed" <<'PY'
import os
import sys
from nacl.signing import SigningKey
os.umask(0o077)
key = SigningKey.generate()
with open(sys.argv[1], "x", encoding="ascii") as output:
    output.write(bytes(key).hex())
print(bytes(key.verify_key).hex())
PY
)
source_digest=$(sha256sum "$fixtures/export-1.json" | cut -d' ' -f1)

python proof.py issue "$fixtures/export-1.json" \
  --source-trust "$fixtures/trust-both.json" --sidecar-seed-file "$seed" \
  --index 0 > "$working/proof.json"

python proof.py verify "$working/proof.json" \
  --pinned-sidecar-public-key "$public_key" \
  --expected-source-sha256 "$source_digest" \
  --expected-run-id synthetic-release-1

rm -f -- "$seed"
python -B test_proof.py
```

The verify command needs only Python, PyNaCl, the proof, and its three
independently provisioned pins. Obtain the expected SHA-256 of the **exact
source-file bytes**, expected run ID, and sidecar public key by a trusted
channel. In the demo the operator computes them directly, but a recipient
must not take any expected value from the proof. A successful response
returns `attestation_verified: true`, `original_export_signature_verified: false`
and only the chosen event. A failure returns a nonzero exit with no event
on stdout. The caller must handle failure before reading any output.

## What is and is not disclosed

- The proof contains the selected event and its salt, zero-based position,
  total number of events, source file/run identifiers, root, and logarithmic
  sibling hashes. It contains **no** other event bodies or salts. Both the
  disclosed event and its siblings' commitment metadata may still be sensitive.
- Leaf, branch and manifest encodings are domain-separated. A leaf binds its
  index and total count; the signed manifest binds the expected source digest
  and run, count, root, schema, and sidecar key fingerprint. Leaves use fresh
  per-event 32-byte random salts, reducing simple guesses for undisclosed
  low-entropy values. Order is the source JSON array, not the sorted ordering
  used in Core's separate portable evidence digest.
- An odd last node is duplicated at each tree level. The verifier checks the
  count-derived path length, index and canonical odd duplication. Bounds:
  10,000 events, 16 MiB source, 1 MiB proof. IDs must be unique within the
  source. Issuing twice creates separate commitments (fresh salts).
- No recipient can deduce source-key trust or independently authenticate the
  original signer just from the proof. Independent proof directly from that
  signer would require a signed inclusion-path-capable format or a source
  signer to issue a separate native commitment.
