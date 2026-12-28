# Offline audit verifier challenge

**Research question:** Can an independent reviewer distinguish a readable evidence archive from one that satisfies an explicitly scoped verification contract?

This small, CPU-only conformance challenge invokes the actual Rust offline verifier, not a second decision engine. It consumes the existing public synthetic signed export and demo public trust store. No hosted account, API key, model weights, GPU, Docker, or customer data is needed. A Rust build may require dependency downloads. All mutations are derived from copies in a temporary directory; the source fixture is unchanged.

## Reproduce

From a clean checkout of this branch or a pinned commit with Python 3 and the repository's Rust toolchain installed:

```sh
cargo build --locked --release --manifest-path rust/Cargo.toml --bin verify_audit_export_bundle_once
python3 benchmarks/offline-verifier-challenge/run.py \
  --binary rust/target/release/verify_audit_export_bundle_once \
  --output /tmp/aigov-offline-challenge.json
```

The output path must not already exist. Run from a clean working tree and record the exact revision and Rust version. The report captures SHA-256 digests of the binary, fixture, trust store, case inputs, the platform, verifier flags, exit codes and expected/observed results.

| Case | ZIP readable baseline | Expected verifier decision |
| --- | --- | --- |
| Intact fixture and expected issuer | true | accept |
| Intact fixture; wrong expected issuer | true | reject |
| Append whitespace to manifest-bound export JSON | true | reject |
| Remove required export file | true | reject |
| Remove `manifest.json` (missing-manifest regression) | true | reject · `manifest_missing` at stage `manifest` |

The readability baseline is deliberately weak, not a competing security tool. The verdicts above are **hypotheses**, not new observed results. An infrastructure/parse/timeout error is counted separately and cannot satisfy an expected rejection. The harness returns nonzero on any mismatch.

The missing-manifest regression is additive: the four cases above it are unchanged. Its ZIP is derived from the same public fixture in a temporary directory by removing exactly one entry, and the runner proves that every surviving entry is byte-identical and that the removed entry is `manifest.json` (`mutation.surviving_bytes_unchanged`). The case also requires the specific observed failure, `manifest_missing` at stage `manifest`, so a nonzero exit for an unrelated reason counts as `error`, not as a pass.

## Integrators

If you maintain an agent framework, CI runner or audit UI, try consuming the JSON report and display each verifier flag and failure reason instead of treating a readable ZIP or a model self-report as a successful audit. If you have an alternative verifier, use an adapter that maps its actual acceptance/error semantics and document any unsupported trust features; don't silently replace the target binary or claim equivalence from these four cases.

## Independent replication

Please post a result (including failures) on [issue #598](https://github.com/AIGovDev/aigov-core/issues/598), including:

- exact commit, working-tree status, OS, architecture, toolchain and command;
- JSON report with binary, fixture, input and trust hashes;
- whether the repeat used an unchanged fixture, alternate environment or independent implementation;
- observed discrepancies and limitations.

A report from a project maintainer is not independent replication. The shipped fixture has a publicly known fixed **test** signing seed; this tests conformance, not resistance to an adversary with the private key. A passing result does not establish completeness of captured real-world actions, legal compliance, performance, or generalized tamper resistance. Do not share production bundles or private keys.

## Technical background

See the [offline verifier guide](../../docs/signed-audit-export-verifier.md) and [Core-backed smolagents demo](../../examples/integrations/huggingface/README.md#reproducible-smolagents-trusted-execution-demonstration). For the separate production file-ledger timing workload, see the [published measurement and raw results](../../docs/evidence/benchmarks/ledger-verification-report-2026-11-30.md).

## Current evidence

The committed ZIP was extracted via GitHub and both mutation transformations were checked locally; the runner was syntax-checked. The actual Rust verifier challenge has **not** been run in the current environment (repository clone blocked by certificate validation). No challenge result is claimed yet.
