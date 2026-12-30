# Corporate CLA reviewed evidence

## Scope

PR #747 introduces support for explicitly reviewed corporate CLA approvals in the existing CLA enforcement and audit scripts. The approval manifest starts empty. No organization or signer is automatically approved by this change.

## Trust boundary

Corporate approvals must be reviewed against the applicable CLA and evidence of the signer's authority before an entry is committed. A GitHub organization name or membership alone is not evidence of authority. The enforcement and audit paths share the corporate verification logic. Existing individual CLA processing remains in place.

## Evaluation gate

Run the following regression checks before accepting the change.

## Validation

From the repository root, run:

```sh
python3 -m unittest discover -s tests -p '*cla*.py'
```

The isolated CLA test suite passed 49 tests on 2026-12-30. It includes corporate approval validation and audit regressions. The expected error output in the API-unavailable test verifies fail-closed behavior.

## Limitations

This change does not establish signer authority or record approval for NeoMundi. Any such approval requires a separate authorized review and a reviewed manifest entry. Full repository checks are verified by the PR's GitHub Actions run.

## Human approval gate

A maintainer must verify the signed agreement and the signer's authority before adding any corporate approval to the manifest. No corporate approval is granted by this PR alone.
