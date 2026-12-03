# Python CLI command migration

The source distribution installs `aigov` as the only command. The public PyPI release `aigov-py 0.2.1` predates the rename and installs the previous command name.

The previous command name is removed from the package metadata. Starting with the next package build, only `aigov` is installed. Automation that invoked the previous name must switch to `aigov` before upgrading; there is no alias. This is a breaking change for those scripts and must be listed in the release notes.

The alias does not change the Python import package (`aigov_py`), HTTP routes, environment variables, or stored evidence. Users must upgrade to a package build containing this change before `aigov` is available from PyPI. A source checkout already exposes `aigov` via its current project metadata.

This change does not imply any legal or regulatory compliance. Follow the [release checklist](releases/release-checklist.md) before publishing a package that contains it.
