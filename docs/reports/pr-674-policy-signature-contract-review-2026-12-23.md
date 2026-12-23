# Change review record: PR #674 policy-signature contract

Date: 2026-12-23  
Pull request: https://github.com/AIGovDev/aigov-core/pull/674

## Scope

This change adds shared policy-signature verification vectors, a Core-side vector consumer test, a CLI consumer-contract test, and a script that regenerates the vectors from Core's canonical policy-signature verifier. It does not change production verification code.

## Review

The vectors cover accepted signatures, key revocation, key activation windows, legacy expiry fields, tampering, and missing trust. Expected outcomes are generated from the Core verifier, and the consuming test checks those outcomes against the same implementation. The CLI test covers the interface Compliance Engine invokes as a separate process.

The vectors provide a useful cross-repository compatibility contract. They do not independently establish that the verifier's policy is correct: expected results are derived from Core itself. A future semantic change must update the contract deliberately and synchronize the Compliance Engine copy.

## Evaluation gate

At the PR's recorded commits, the vector contract test passed 12/12 and the CLI consumer contract test passed 14/14. The full current-head Python and Rust suites are not claimed. GitHub Actions previously failed because this required review record was missing; checks have been restarted after adding it and are pending.

## Human approval gate

This report is not a human security approval. No reviewer approval is recorded here. Merge remains subject to the repository's normal review and branch-protection requirements.

## Conclusion

No production behavior changes in this PR. The change is suitable as a contract-test addition once required repository checks pass. This is a scoped change review, not an independent security audit.
