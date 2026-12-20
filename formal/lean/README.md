# Lean 4: effect authorization abstraction

Run from the root with Lean 4 v4.19.0 (no Mathlib, no package downloads beyond the compiler):
```sh
lean --version
lean formal/lean/Authorization.lean
```
The file specifies a Boolean predicate over the **current** approval, action binding, tenant and one-use status. An effect via the registered gate requires eligibility and a performer state change. It includes a single-use state update, proof statements for denial, no-op and mediated effect soundness, and executable counterexamples for monitoring-only and stale snapshots.

The assumptions are deliberately explicit: authorization state is observed at the relevant commit point; consumption is atomic in the abstraction; every observed effect is mediated; the performer flag comes from an independent oracle. These are not established by this model. It does not formalize scheduling, failures, retries, cryptography, database isolation, multi-action capabilities, or external effects atomic with revocation. A runtime receipt is not an independent state observation.

This complements, rather than replaces, [the existing bounded TLA+ authorization models](../README.md). It is a stand-alone abstract specification, not a proof of implementation correctness or legal compliance. Compiler verification must be evidenced by a successful Lean run; do not treat source review as proof checking.
