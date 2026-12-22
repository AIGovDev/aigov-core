# Tenant-bound signing keys and cross-tenant refusal (2026-12-22)

## Scope

Phase 2: tenant isolation for trust registries and signing keys.

- Registry schema `aigov.crypto_trust.v3`: each key names its tenants explicitly (`*` or a list of distinct labels).
  Both languages refuse a missing, empty, repeated, or ambiguous binding at load. A v2 registry has no tenant binding.
- Runtime enforcement (Rust `policy_signing::verify_hybrid_policy`, Python `policy_hybrid.verify_hybrid_policy`): after both
  signatures verify, the key the envelope names must be bound to every tenant the bundle selects. An unbound key, a bundle
  naming no tenant, or a bundle tenant outside the key's binding is refused, and the next record is tried.
- The migration (`trust_migration`) requires `--tenants`. There is no default, so a legacy key is never granted every tenant.
- `add_hybrid_record` refuses to write a record the tenant check would reject.

## Tests

- Rust `policy_hybrid_profile` (28): a tenant-bound key signs for its tenant; a wildcard key covers any tenant; cross-tenant
  substitution refused; partial cover refused; a named key cannot sign a wildcard bundle; a bundle naming no tenant refused;
  an unbound v2 key refused for a tenant bundle; empty binding refused at load; ambiguous or repeated binding refused at
  load; a changed selector breaks the digest before scope; the envelope is checked against the registry key that signed it.
- Python: `test_policy_hybrid_interop` (cross-tenant substitution refused by both verifiers and the migration step),
  `test_trust_migration` (tenant requirement, ambiguous and repeated tenants refused), `test_crypto_trust_reference`.
- 145 Python trust, migration and interop tests pass with every Rust helper built; none skipped.

## Evaluation gate

Status: pass for the local checks below. Repository CI on the merge-group commit is the authority for merge.

- `cargo test --locked`: 632 passed, 0 failed, 49 ignored (PostgreSQL-gated).
- `cargo clippy --locked --lib -- -D warnings`: pass. `cargo fmt --all --check`: pass.

## Limitations

- A tenant binding is a claim the registry operator makes. Nothing in the envelope names a tenant, so a key bound to `*`
  can sign for any tenant; that is by design and must be granted deliberately.
- The runtime path resolves one trust-layer registry per deployment. Separate registries per tenant are not implemented.

## Human approval gate

Status: pending maintainer review.

Reviewer: pending.
