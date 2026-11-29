# Migrating one tenant's ledger from the filesystem to PostgreSQL

Status: procedure implemented and tested on synthetic ledgers (`python/tests/test_pg_migration.py`). **Production migration is not
approved.** Run it on a tenant only with the owner's written approval, after the dry run and a backup (below). Never run it against
customer data in a test environment.

## What the tool does

`migrate_ledger_to_postgres --tenant <id> --source <audit_log__id.jsonl> --manifest <path> [--dry-run]`

1. Reads the source file **read-only** and verifies all of it, strictly:
   - every line is a ledger record, and the file ends with a newline (a torn last record refuses);
   - each record's `prev_hash` matches the previous record, and each `record_hash` matches its content;
   - each record is a parseable evidence event; event ids are unique;
   - an approval consumed by more than one record in the source refuses (the source itself authorized twice).
2. Dry run: stops here and writes the manifest with `outcome: dry_run_verified`. Nothing is written to the database.
3. Import, in one transaction for the tenant:
   - locks the tenant's head row, so Core instances writing that tenant wait;
   - if the database holds nothing for the tenant, inserts every record with its original sequence number, hashes, and event JSON,
     and derives the approval consumptions from the consequential records;
   - if the database already holds exactly this ledger, does nothing (`already_imported`);
   - if it holds anything else, refuses and changes nothing;
   - compares the rows it inserted with the source record by record before committing.
4. Writes the manifest: source file name, source SHA-256, record count, head hash, outcome, time. It never contains the database URL.

Exit codes: `0` verified, imported, or already imported; `2` refused (nothing written); `1` configuration or infrastructure error
(nothing committed).

## Procedure (per tenant, after approval)

1. **Freeze the tenant.** Stop writes to the tenant on the filesystem host (stop the Core that serves it, or route the tenant to no
   host). A write made after the source was read is not in the import, and the import refuses if the database then differs.
2. **Back up.** Copy the source ledger file and its directory to the offsite backup location (see the backup section of
   `multi-host-database-mode.md`). Record its SHA-256.
3. **Dry run.** `migrate_ledger_to_postgres --tenant T --source S --manifest dry.json --dry-run`. Expect exit 0 and
   `outcome: dry_run_verified`. Exit 2 means the source does not verify: stop, do not work around it, and report.
4. **Schema.** Confirm the database has the migrations applied: `_sqlx_migrations` holds 7 successful entries. The tool refuses
   otherwise.
5. **Import.** `AIGOV_DATABASE_URL=... migrate_ledger_to_postgres --tenant T --source S --manifest import.json`. Expect exit 0 and
   `outcome: imported`.
6. **Independent verification.** Recompute the chain from the database rows and compare them with the source file (the test
   `_verify_against_source` is the reference procedure). Confirm `GET /verify` on a database-mode host returns `ok: true`.
7. **Cut over.** Start (or restart) the Core that serves the tenant with `AIGOV_LEDGER_BACKEND=postgres`. Confirm `/ready` returns
   200 and that a consequential call for an already consumed approval is refused.
8. **Keep the source.** Do not delete the filesystem ledger. It is the rollback target and the offsite copy.

## Rollback

- **Before the first database-mode write for the tenant:** restart the Core with `AIGOV_LEDGER_BACKEND=filesystem`. The source is
  unchanged (the tool never writes it), so the filesystem host serves the tenant as before. Test: `test_rollback_keeps_the_filesystem_ledger_authoritative_and_unchanged`.
- **After database-mode writes:** the filesystem ledger is behind the database. Rolling back needs an export of the new records from
  the database into a file ledger, with its own verification. That export procedure is **not built**. Until it is, do not roll back
  a tenant after it has taken database-mode writes; restore from backup instead, after the owner decides.
- The database rows cannot be deleted by the tool or by Core: the `ledger_events` table is append-only (triggers). Removing a wrongly
  imported tenant requires a database restore from a backup taken before the import.

## Failure behaviour (tested)

| Situation | Result |
|---|---|
| Source record altered | exit 2, nothing written (`a_tampered_source_is_refused_and_nothing_is_written`) |
| Torn last record | exit 2 (`a_partial_last_record_is_refused`) |
| Source consumed one approval twice | exit 2 (`a_source_that_consumed_one_approval_twice_is_refused`) |
| Database holds a different ledger for the tenant | exit 2, the existing ledger is unchanged (`a_database_holding_a_different_ledger_for_the_tenant_refuses_the_import`) |
| Interrupted during the import | the transaction rolls back; no rows, no consumptions, no manifest; rerun succeeds (`an_interrupted_migration_leaves_nothing_behind_and_can_be_rerun`) |
| Run twice | the second run is a no-op (`a_second_import_of_the_same_ledger_is_a_no_op`) |
| Core writes during the import | the tenant's head lock serializes them; a write that lands before the import's snapshot makes the import refuse |

## What the migration does not carry

- `request_digest` and `principal_id` are empty for imported records (the file ledger did not store them). A retry of an imported
  event id is refused as a duplicate, without disclosure, because its digest does not match.
- Issued authorizations are not in the file ledger, so none are imported. An imported approval that was consumed stays consumed.
