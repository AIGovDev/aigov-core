# Verify a signed AIGov audit export in GitLab CI

A release job can generate an audit export without proving that the export came
from the signer your team trusts. Add this job before promotion to check the
export against a key that your team configured independently.

## Run the synthetic test

The [ready-made test pipeline](../../examples/integrations/gitlab/gitlab-ci.example.yml)
uses this component from the same commit, so there is no need to register it in
the GitLab Catalog. See the [fixture instructions](../../examples/integrations/gitlab/README.md)
for how to run it and test rejection. Its public test trust key must never be
configured in another environment.

## Add it to a consumer project

1. Put the component project on the **same GitLab instance** as your consumer
   project and pin the component to a reviewed commit SHA. A GitHub URL is not
   an `include:component` target. See [GitLab's component reference](https://docs.gitlab.com/ci/components/#use-a-component).
2. Make a prior job produce the signed JSON export and pass it as a pipeline
   artifact. The verifier input is a path inside the consumer checkout, not a
   URL. Use synthetic data for this first run.
3. Set `AIGOV_POLICY_TRUST_ED25519_JSON` in the consumer project's trusted
   CI/CD settings, preferably as a protected variable on protected refs.
   Provision the correct public key out of band. Do not copy a key from the
   export or let an untrusted branch select the key or runner.
4. Include the component in the consumer's `.gitlab-ci.yml`. Replace the
   example namespace and SHA with those of your staged component project.

```yaml
include:
  - component: "$CI_SERVER_FQDN/my-group/aigov-components/verify-aigov-evidence@COMPONENT_SHA"
    inputs:
      evidence_path: "evidence/audit-export.json"
      stage: test
```

## Try the synthetic control

Use the [disposable example pipeline](../../examples/integrations/gitlab/gitlab-ci.example.yml) and its [fixtures](../../examples/integrations/gitlab/fixtures/) first. The original signed export verifies even though its historical decision is `BLOCKED`. The modified export must fail the verification job. Passing signature verification and approving a release are different decisions.

## Read the result

- A passing job means the supplied export met the Core verifier's signature and
  integrity checks against the configured trust anchors. It reports the
  recorded historical verdict separately; the valid synthetic fixture passes
  verification while returning `decision_verdict: BLOCKED`.
- A modified export, an untrusted signing key or a missing file must not pass.
  Fix the producer, artifact handoff or trust configuration before retrying.
- The check does not verify the current state of a target system, authorize a
  deployment, attest that the artifact being promoted matches this export, or
  certify compliance. Keep it separate from deployment approval.

The verification is local and needs no live Core service. The sample job runs
on a Linux container runner and needs network access to fetch a specific public
Core source snapshot (checked by SHA-256) and install the locked Python
dependencies. For environments without egress, first provision and approve a
trusted equivalent runner image. Do not substitute an unrelated package named
`aigov` from a public package index. Keep deployment approval separate from
the verification job.
