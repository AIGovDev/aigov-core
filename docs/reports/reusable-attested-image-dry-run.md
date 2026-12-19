# Reusable GitHub image dry run

## Evaluation gate

- Adds an opt-in reusable CI workflow, with no autonomous trigger. It executes the previously verified branch-only fixture from pinned commit `32bf0e787dd3bb42e5cf52582d22b10a02fb691c`.
- The same workflow run supplies two immutable Docker image archive files. The callee verifies both against the actual caller repository, workflow path, branch ref, and source commit before running the live Core comparison. The archive digest is a SHA-256 of archive bytes, not an OCI registry manifest digest or a Docker configuration/image ID.
- The intended validation is a distinct-repository call from a pinned, dedicated test branch. Hosted results, not this report, establish whether a run passed.

## Human approval gate

Only a synthetic approver, runner-local target and disposable database are used. No inherited secrets, package publication, remote deployment, or production approvals. Normal maintainer and CI review still apply.
