# Exercise the exact AIGov template through Backstage Scaffolder

Requires Node.js 24 and Python 3. Run only on a disposable development machine
or isolated test runner. The official Backstage testing host creates an
ephemeral HTTP listener, uses a temporary workspace and SQLite, and uses test
authentication rather than production credentials.

```sh
cd examples/integrations/expansion/backstage/dry-run
npm ci
# With the disposable Python environment active:
python3 -m pip install --only-binary=:all: --no-deps PyYAML==6.0.3
npm test
```

The test posts the current `../template.yaml` and all files in `../skeleton` to
the Scaffolder's actual `POST /api/scaffolder/v2/dry-run` endpoint. It checks
that `fetch:template` really renders the three files, the rendered ownership
policy contains the requested component and team, and the generated smoke
script succeeds. An invalid team value must return HTTP 400. It separately
checks that the upstream `publish:gitlab` action is **skipped** in dry-run.
The example output URL is a placeholder, not a created repository. The test
supplies no GitLab token and does not create a repository or catalog entry.

This verifies the Scaffolder backend (4.3.2) and the official GitLab action
registration (0.12.5) on synthetic inputs. It does not validate production
identity, permission configuration, or publishing to a GitLab group.

[Backstage dry-run API](https://backstage.io/docs/features/software-templates/api/dry-run/)
