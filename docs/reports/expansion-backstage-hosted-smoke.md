# Backstage Scaffolder dry-run validation

## Evaluation gate

- Run the existing smoke through Backstage Scaffolder's local `POST /api/scaffolder/v2/dry-run` endpoint on a disposable standard GitHub-hosted Ubuntu runner. Node 24.24.0 and the lockfile pin the test toolchain and dependencies. Actions are commit-pinned; checkout does not persist credentials.
- Require the real template fetch/render to complete, all three expected files to be rendered, the generated Python policy smoke to pass, an invalid team to return HTTP 400, and the official `publish:gitlab` action to be skipped. Use the exact workflow result on the PR head for hosted evidence, not the expected test outcome.

## Human approval gate

No real GitLab project, publishing token, external API write, or deployed service is involved. The temporary backend, SQLite database and synthetic rendered files are test-only. This does not establish production authorization or catalog publication. Normal branch protections apply.
