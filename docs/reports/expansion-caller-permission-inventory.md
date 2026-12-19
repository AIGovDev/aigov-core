# Audit report: caller permission inventory

## Evaluation gate

- PR #634 adds assertions to the existing enterprise HTTP integration test and documents the authenticated caller's read-only view. It does not change runtime code or role definitions.
- Run the ignored `enterprise_api_http` integration test on an empty disposable PostgreSQL database with the local test JWKS server. Confirm the same synthetic identity has the promotion grant in its compliance-officer team and does not have it in its viewer team. The test target and its result must be visible in the run log; a green general workflow is insufficient evidence.
- The standalone request example uses loopback HTTP and filters output to roles and flags. No deployment, organization-wide inventory, hosted identity provider, or production authorization is asserted.

## Human approval gate

Keep the PR in draft until the exact integration test and required checks pass. Use only synthetic identities and a disposable database. Do not copy tokens or identities into the report, change production roles, or bypass branch protection.
