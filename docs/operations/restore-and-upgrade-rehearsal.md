# Isolated Core restore and historical upgrade rehearsal

This records three separate checks on synthetic data. No production service,
customer data, migration history, or deployment configuration was changed.

## Results

| Check | Result | Runtime and scope |
|---|---|---|
| Signed ZIP verification | PASS; changed attachment rejected | Rust verifier built with `cargo build --locked --bin verify_audit_export_bundle_once` at `76fd3645d0613317f31017baf6ff0497f2196ec6` (Rust 1.100.1). Uses the committed signed fixture. |
| Same-build backup and restore | PASS for one synthetic event | PostgreSQL 17.12, filesystem ledger plus auxiliary PostgreSQL DB. Core binary from the [pinned staging CI artifact](https://github.com/AIGovDev/aigov-core/actions/runs/50297464910/artifacts/17226093203), built from `0f3ed34cda21f2084b56ab846a5b38d54cbaf74a`. |
| Historical v0.3 to pinned staging in-place auto-migration | **BLOCKED**; old binary can restart on the tested backup copy | Historical tag `v0.3.0-core-replay-operations`, exact commit `15472594da57da715785c1e812a1716d0b512829`, built from its locked Rust source. Target binary is the same staging artifact as above. No compatibility guarantee for other tags or storage modes. |

The staging artifact's embedded binary checksum checked out; binary SHA-256:
`947a2a7e23c886a46de29010c1f48c12d8598e3082af8da17e4373606a5dc94e`.
The binary's `/health` returned `build_revision: unknown`; the build is
identified by the CI workflow commit and artifact checksum, not a revision
string reported by the binary.

### Full signed ZIP, not JSON-only verification

The checked-in `examples/signed-audit-export-bundle/demo.valid.zip`
(SHA-256 `bd730afc2b30a5e5636c45dd6e96f81e13b0281f625b17a51b7900ae54b8d4bf`)
returned exit 0 and `overall_status: success`, with signature verification,
manifest-file hash agreement, resolved references, canonical digest verification
and replay validation all true. The trust input was the separate synthetic
`trust-demo.json` supplied by the fixture maintainers in the pinned checkout.
The checked ZIP was not regenerated. A temporary copy with a byte added to
`evidence/discovery.json` returned exit 1, `hash_mismatch` and
`manifest_file_hash_mismatch`. The original remained unchanged. This says
nothing about trust in the fixture's test key for real data.

### Same-build restore

1. Started the pinned Core in dev with a new loopback-only PostgreSQL database
   and a private filesystem ledger. Core recorded 11 SQL migrations.
2. Appended one synthetic discovery event and called the documented export and
   chain-verification endpoints. Stopped the application, took a `pg_dump`
   custom-format backup and copied the quiesced ledger, then removed only the
   original scratch ledger.
3. Restored the dump using `pg_restore --exit-on-error` into a fresh database
   and copied the ledger to a fresh directory. Restarted the same binary with
   auto-migration disabled. `/ready` and `/verify/:run_id` passed. The restored
   database retained 11 successful migration rows, and the ledger yielded the
   original event, verdict, event-content digest, and chain-head digest.
4. The path of the new ledger differed. A new export embeds this in
   `run.log_path`, and its whole-bundle digest differed. Compare event and
   chain digests for a re-export of restored state; verify previously signed
   packages as their original bytes rather than expecting re-exported bundles
   from a different path to be byte-identical.

### Historical upgrade, observed blocker

Started the old binary on a fresh PostgreSQL 17.12 database with its two
migrations and wrote a synthetic event. Stopped it, backed up the DB and
quiesced ledger, and restored them into a separate candidate DB/directory.
The current binary with automatic migrations enabled exited 1 before serving:

> migration failed: migration 1 was previously applied but has been modified

Both historical migration files (`0001_core_api_key_usage.sql` and
`0002_core_issued_api_keys.sql`) differ in the target source: their table and
index names were changed after the historical release, which changes the
SQLx-tracked SHA-384 checksums. The replay confirmed that the two successful
historical migration rows and their checksums remained unchanged after the
refusal. The old binary then restarted on that candidate copy, and
`/verify/:run_id` plus event/chain digest comparison passed. This is a
**blocked upgrade**, not an upgraded service or a repaired migration.

For an installation that still uses the historical migration checksums, do not
start the newer binary against the only copy of the database. Keep the original
untouched and perform the rehearsal on a separately restored copy.

## Safe next step: test a versioned, reversible bridge

Do not rewrite `_sqlx_migrations`, skip checksum validation, or blindly
restore the old SQL files in the release tree. Reverting those files would
invert the incompatibility: databases already initialized using the divergent
newer migration files would then have their own previously applied checksums
rejected. Fresh installs, historical-lineage installs, and newer-lineage
installs must be distinguished explicitly.

A candidate bridge should leave both applied migration histories intact. Build
a fresh target instance, snapshot and authenticate a stable legacy source, and
make an explicit versioned data-copy transformation to the new schema with an
inventory and dry-run report. Preserve the authoritative ledger as its own
quiesced backup and retain the original installation for a controlled rollback.
Before any production use, independently test both database lineages plus a
fresh install, then require schema readiness, data-count/semantic equivalence
(including key metadata and usage without exposing raw keys), chain and
signature verification, no duplicates on a second run, and a tested rollback
with the source unchanged. The procedure above does not implement that
bridge, and this note does not authorize cutting over.

## Follow-up: clean destination rehearsal

[PR #627](https://github.com/AIGovDev/aigov-core/pull/627) records a verified synthetic legacy-to-clean-target copy with the real v0.3 and staging runtimes and PostgreSQL 17.12. It preserved the one ledger record and its content and chain digests, handled idempotence and conflicting destination state, and reverified the restored old instance. This does not resolve or authorize the blocked in-place upgrade.
