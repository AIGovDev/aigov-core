# GitLab CI signed export verification fixture

[Operator guide](../../../docs/integrations/gitlab-evidence-verification.md)

1. In a disposable GitLab project, copy `gitlab-ci.example.yml` to the project root
   as `.gitlab-ci.yml`. Commit it together with the root `templates/` component and
   the fixture files at their existing relative paths.
2. Run the pipeline on a Linux container runner. The job `aigov:verify-evidence`
   should return `ok: true`, run ID `gitlab-synthetic-v1`, and the separately
   reported historical decision `BLOCKED`.
3. Change the example's `evidence_path` to
   `examples/integrations/gitlab/fixtures/tampered-evidence.json` and rerun. The job
   should fail rather than accept the altered decision.

Both exports and the separately supplied [public test trust store](fixtures/trust.test.json)
are synthetic. This test key is never an anchor for real data. The check does not
deploy anything or prove a real operation succeeded.
