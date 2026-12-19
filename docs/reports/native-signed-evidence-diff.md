# Native signed audit export diff

## Evaluation gate

- Adds a local CLI command that authenticates both inputs against independent
  caller-supplied trust before projecting three fields from the authenticated
  payload. The comparison never grants deployment or execution approval.
- The parser rejects ambiguous JSON and the command requires v2/v3
  document-bound signatures, preserving Core's live key lifecycle checks.
  No partial diff is emitted if one input is missing, untrusted or modified.
- Six local CLI integration tests passed on Python 3.12.16 with the Core
  lockfile environment and the updated CLI source, using the existing
  synthetic Ed25519 fixtures. Tests exercise a changed pair, identical input,
  tampered recorded verdict, duplicate key, missing and wrong trust, and
  explicit trust. The two known valid inputs have different historical verdicts.
- This change does not add a signing scheme, change policy semantics, use a
  network API, or claim production or customer validation.

## Human approval gate

No external deployment, credential access, customer data or new entitlement
is involved. This remains subject to ordinary staging checks and review.
