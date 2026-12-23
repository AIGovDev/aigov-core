# Lean 4 effect authorization abstraction audit

## Scope

PR #663 adds an executable Lean 4 abstraction and a checksum-verified compiler workflow. It changes no Rust/runtime paths, database schema, credentials, deployment or CI protections. The formal model assumes current authorization at commit, atomic consumption and complete mediation; it does not prove implementation refinement or external side-effect atomicity.

## Evaluation gate

Status: pass for the standalone model; repository-wide gates remain pending.

- Local Lean 4.19.0 (Linux x86_64, compiler commit 6caaee842e94) exited 0 on formal/lean/Authorization.lean: eight named theorems and six executable examples; four printed axiom reports contain only propext, not sorryAx.
- GitHub [Lean job](https://github.com/AIGovDev/aigov-core/actions/runs/50691825647/job/156420665099) independently completed successfully on PR head 34423a9de6e8389a954ee847f73adb0b39945292.
- The prior repository report_gate failed because the required docs/reports entry was missing; downstream failures were consequential. This report addresses that requirement without changing the gate. Rerun and review actual outcomes, including the TLA+ workflow and portable evidence checks.

## Security assessment

No runtime execution changes; the model is only an abstract research artefact. The compiler download is a versioned official release with a pinned SHA-256; workflow permissions are contents: read. Dependencies and branch protections are unchanged. No production guarantee or legal compliance claim follows.

## Human approval gate

Status: pending maintainer review and protected merge queue.
