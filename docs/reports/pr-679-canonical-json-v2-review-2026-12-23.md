# Change review record: PR #679 canonical JSON v2

Date: 2026-12-23  
Pull request: https://github.com/AIGovDev/aigov-core/pull/679

## Scope

This change versions the Python canonical JSON behavior as v2 and rejects NaN and positive or negative infinity in the audit, standards-digest, and policy-signature serializers. Tests record v1 and v2 outcomes and assert that finite Python outputs remain byte-identical.

## Review

Refusing non-finite numbers avoids emitting NaN/Infinity tokens that are not valid JSON. The versioned vectors make the intended Python behavior explicit and check the finite-input compatibility claim.

Known limits remain: the Rust canonicalizer is not changed by this PR and may map non-finite numbers to null; Python and Rust also format some finite floats differently. These differences can affect cross-language digests and must be addressed in a separately reviewed, versioned change before claiming cross-language canonicalization parity. This PR does not claim that parity.

## Evaluation gate

The PR records 50 passing canonical JSON version/contract tests and 653 passing tests in a targeted Python run. That targeted run had one error in an unrelated adversarial HTTP test because the release Rust binary was not built; the same error was observed on the unmodified staging branch. The full Python and Rust suites were not run for this PR. GitHub Actions previously failed because this required review record was missing; checks have been restarted after adding it and are pending.

## Human approval gate

This report is not a human security approval. No reviewer approval is recorded here. The documented Rust behavior and float-format divergence remain explicit limits; merge remains subject to normal review and branch protection.

## Conclusion

The change is appropriately scoped as a Python-only, versioned refusal of non-finite values. It should not be treated as resolving the separate Rust behavior or float-format divergence. This is a scoped change review, not an independent security audit.
