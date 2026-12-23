# Change review record: PR #674 policy-signature contract

Date: 2026-12-23  
Pull request: https://github.com/AIGovDev/aigov-core/pull/674

## Scope

This change adds shared policy-signature verification vectors, a Core-side vector consumer test, a CLI consumer-contract test, and a script that regenerates the vectors from Core's canonical policy-signature verifier. It does not change production verification code.

## Review

The vectors cover accepted signatures, key revocation, key activation windows, legacy expiry fields, tampering, and missing trust. Expected outcomes are generated from the Core verifier, and the consuming test checks those outcomes against the same implementation. The CLI test covers the interface Compliance Engine invokes as a separate process.

The vectors provide a useful cross-repository compatibility contract. They do not independently establish that the verifier's policy is correct: expected results are derived from Core itself. A future semantic change must update the contract deliberately and synchronize the Compliance Engine copy.

## Verification evidence

At the PR's recorded commit, the vector contract test passed 12/12. The CLI consumer contract test passed 14/14 at the recorded consumer-test commit. The full current-head Python and Rust suites are not claimed here. GitHub Actions' compliance workflow currently fails because this required report file is absent; the report-gate failure is unrelated to test results.

## Conclusion

No production behavior changes in this PR. The change is suitable as a contract-test addition once required repository checks pass. This is a scoped change review, not an independent security audit.
