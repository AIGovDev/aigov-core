# Marketplace screenshot capture procedure

The five committed screenshots are direct captures of real terminal output from the current implementation. They are not Cursor application screenshots. Use the procedure below to reproduce those captures; if Cursor requires product-UI screenshots or different dimensions, capture them in Cursor before portal submission.

## 1. Prepare reference outputs

```bash
python3 scripts/record_cursor_marketplace_demo_evidence.py
```

This records `assets/capture-evidence/demo-flow-evidence.json` (validation metadata from real MCP CLI runs).

Do **not** generate placeholder banners, watermarked layout tiles, or mock HTML captures.

## 2. Environment

- Full AIGov repository checkout
- MCP wired from `plugin.json` / `.cursor-plugin/mcp.json`
- Capture the real terminal window at 1317×884; do not synthesize or edit command output

## 3. Capture sequence

| # | Save to | Action |
| --- | --- | --- |
| H | `assets/listing/aigov-marketplace-hero-2400x800.png` | Real marketing hero (2400×800) — design or capture; not a composed script output |
| 1 | `assets/listing/aigov-cursor-mcp-01-installation-check.png` | Terminal: `installation-check` shows `"ok": true` and `"mcp_tools_available": true` |
| 2 | `assets/listing/aigov-cursor-mcp-02-gate-pass.png` | Run `aigov_gate_reports`; show `"ok": true` |
| 3 | `assets/listing/aigov-cursor-mcp-03-evidence.png` | Run `aigov_verify_evidence_pack` on example JSON |
| 4 | `assets/listing/aigov-cursor-mcp-04-dry-run.png` | Audit template dry-run with `wrote_file: false` |
| 5 | `assets/listing/aigov-cursor-mcp-05-rules.png` | Rules panel with three `.mdc` titles visible |

Compare terminal output against `demo-flow-evidence.json` when verifying captures. The checked-in captures were made in a temporary workspace and therefore show that environment's absolute path where the CLI prints one.

## 4. After capture

1. Update `marketplace-assets.json` if any captures are replaced; keep exact dimensions and describe the capture accurately.
2. Keep the screenshot checklist checked only while all five files are committed and current.
3. Run `make cursor-marketplace-listing-check` — must pass before portal upload.
