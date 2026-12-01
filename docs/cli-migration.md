# Python CLI command migration

The current source distribution installs `aigov` as the primary command. The public PyPI release `aigov-py 0.2.1` predates the rename and installs `govai`.

Starting with the next package build that includes this compatibility change, both `aigov` and the legacy `govai` command invoke the same CLI. New documentation and scripts should use `aigov`. Existing automation using `govai` can continue to run while teams migrate; the alias is retained for compatibility and is not the preferred product name.

The alias does not change the Python import package (`aigov_py`), HTTP routes, environment variables, or stored evidence. Users must upgrade to a package build containing this change before `aigov` is available from PyPI. A source checkout already exposes `aigov` via its current project metadata.

This command alias does not imply any legal or regulatory compliance. Follow the [release checklist](releases/release-checklist.md) before publishing a package that contains it.
