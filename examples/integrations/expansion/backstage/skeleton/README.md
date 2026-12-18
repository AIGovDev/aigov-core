# ${{ values.name }}

Starter owned by `${{ values.owner }}`. This repo contains a synthetic writing tool
and a smoke test for its ownership metadata. It has no production permissions.
Run `python -m pip install PyYAML` and `python test_policy.py`.

To verify a signed AIGov export in GitLab CI, use the
[separate integration guide](https://github.com/AIGovDev/aigov-core/blob/6cdd4924b2ad464614f025898070d75918cecc36/docs/integrations/gitlab-evidence-verification.md)
once that component is available on your GitLab instance.
