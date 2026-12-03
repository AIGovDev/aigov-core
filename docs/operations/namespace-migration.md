# Namespace migration: inventory of retired-name references on `staging`

Status: **assessment only.** Nothing on `staging` has been changed, and nothing here is merged. The intended namespace is AIGov. The retired
name is written here only as "the retired name", because the branding test (`python/tests/test_branding_namespace.py`) forbids the token in
the whole repository, and this document must not add an exception to it.

This branch (`feat/multi-host-core-integration`) contains no occurrence of the retired name. `staging` contains nine files. The inventory
below was taken with `git grep -i` against `origin/staging`, and every line was read in context.

## Inventory on `staging`

| # | File | What the reference is | Functional? | Behaviour if removed |
|---|---|---|---|---|
| 1 | `python/pyproject.toml` (`[project.scripts]`) | A second console entry point, kept as a "backward-compatible alias for users of the published legacy command" | Yes (public entry point) | Users of the published package that run the legacy command get "command not found" after upgrading |
| 2 | `python/tests/test_cli_entrypoint_metadata.py` | Asserts that the legacy entry point maps to the same function as the primary one | Yes (tests item 1) | Test must change with item 1 |
| 3 | `docs/cli-migration.md` | Describes the legacy command as supported during migration | No (documentation) | Documentation becomes wrong if item 1 is removed without a notice |
| 4 | `docs/reports/aigov-cli-distribution-compatibility.md` | Historical report of the clean-wheel reproduction (`aigov-py==0.2.1` exposes the legacy command, not the primary) | No (historical evidence) | Must be kept as evidence; wording may be corrected, findings may not |
| 5 | `docs/reports/hf-space-mcp-tool-name-fix-2026-12-01.md` | Historical report: the Hugging Face Space expected a tool name that did not exist | No (historical evidence) | Keep; the tool names are themselves historical |
| 6 | `docs/integrations/smolagents-mcp.md` | MCP tool names in a published integration guide | Yes (names an agent calls) | Renaming breaks any agent that uses the old tool names |
| 7 | `docs/architecture/multi-host-core.md` | A database table name (issued API keys) | Yes (schema) | Renaming needs a migration of the database table |
| 8 | `research/lesswrong-control/README.md`, `control_benchmark.py` | Environment variables read by the research script | Yes (runtime configuration) | Scripts that set the old variables stop working |

## Backward-compatibility assessment

- **Published package (`aigov-py` 0.2.1).** It installs both the primary command and the legacy command. Removing the legacy command in a
  new release breaks users who still type it. There is no evidence in this repository of how many users run it.
- **Agents and the Hugging Face Space.** Item 6 lists tool names that an external agent calls. A rename is a breaking change for that
  agent, even if the server changes at the same time.
- **Database (item 7).** A table rename is a migration with data, not a text change. It must go through the migration sequence used for
  the other schema changes (`rust/migrations/`), and it must not be changed in a documentation pass.
- **Historical reports (items 4 and 5).** These are evidence of what was found at the time. The branding requirement is met by
  correcting terminology in new text, not by rewriting the findings.

## Recommended sequence (owner decision required)

1. **Deprecation (one release).** Keep the legacy command in the published package and print a deprecation notice when it is run. Keep
   the documentation of the notice in `docs/cli-migration.md`. No new reference to the legacy name is added anywhere. The entry point
   itself is the only remaining occurrence of the retired name on `staging`, and it is not a permanent allowlist: it has a removal date.
2. **Removal (the next release after the date).** Remove item 1 and item 2 together. Item 3 is updated to say the command was removed.
   Items 4 and 5 are historical and keep their findings; their terminology is corrected in a dated note, not by editing the findings.
3. **Tool names (item 6).** Publish the primary tool names, and keep the old names as aliases for one release, returning a deprecation
   field. Remove the aliases in the release after.
4. **Environment variables (item 8).** Read the primary variable names, and fall back to the old names for one release with a warning.
5. **Database table (item 7).** A reviewed migration: create the new table, copy the rows, keep the old table read-only for one release, then
   drop it. This is out of scope for a branding change.

## What this branch does about it

Nothing on `staging` is changed. This branch has no occurrence of the retired name, so the branding test passes here. Merging this branch
into `staging` does not by itself make `staging` pass the branding test: that test on `staging` depends on steps 1 and 2 above, which need the
owner's decision on the deprecation date. The alternative, keeping the entry point under an exception in the test, is not recommended.
