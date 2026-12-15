# Screenshot plan (Cursor Marketplace)

Current committed stills are **1317×884** terminal captures. They show real AIGov command output and repository rules; they are not captures of the Cursor application UI. Capture at the target portal's required dimensions only if Cursor specifies a different size. Redact personal notifications and secrets in any future captures.

**Publication status:** plugin is **not live** in Cursor Marketplace. Hero and five fresh terminal screenshots are committed; legal/marketing review and portal submission remain pending.

## Ordered real captures (portal upload)

Save under `assets/listing/` per [`manual-capture-procedure.md`](manual-capture-procedure.md).

| # | Filename | Scene |
| --- | --- | --- |
| H | `aigov-marketplace-hero-2400x800.png` | Marketing hero banner (2400×800) |
| 1 | `aigov-cursor-mcp-01-installation-check.png` | Real terminal output: `installation-check` shows `"ok": true` and `"mcp_tools_available": true` |
| 2 | `aigov-cursor-mcp-02-gate-pass.png` | Real terminal output: report gate passes with exit code 0 |
| 3 | `aigov-cursor-mcp-03-evidence.png` | Real terminal output: evidence-pack validation succeeds on example JSON |
| 4 | `aigov-cursor-mcp-04-dry-run.png` | Real terminal output: audit-template dry-run writes no file |
| 5 | `aigov-cursor-mcp-05-rules.png` | Real terminal output: current repository rule filenames |

CLI reference output: `assets/capture-evidence/demo-flow-evidence.json`.

## Alt text guidance

Describe the **governance action** (gate pass, evidence validation), not Cursor chrome jargon.

## Optional motion

If Cursor requests video: 720p, ≤60s, follow `demo-flow.md`. Status `not_required` in `marketplace-assets.json`.
