# Historical metadata bridge rehearsal (disposable PostgreSQL only)

The normal in-place upgrade from historical `v0.3.0-core-replay-operations`
to the pinned staging build is [blocked by an already-applied migration
checksum](https://github.com/AIGovDev/aigov-core/pull/621). Do not
change any recorded checksum or restore historical SQL files over the
newer lineage. This example tests a different route on synthetic data:
native initialization of a fresh target and an explicit transactional copy
of only the two compatible historical metadata tables. The authoritative
filesystem ledger is backed up and restored separately without rewriting
its event bytes.

This is not a production migration utility. The tool accepts only a high
port on `127.0.0.1`, two fixed scratch database names, two exact source
revisions, and at most 100 records per table. It rejects extras in the source
database's public schema, schema drift, migration-history differences and
conflicting or partial target data. Back up the entire source, not just
these tables; this scope does not include unrelated public or non-public
data, cloud state, policies, signing secrets, or object storage.

## Prepare a disposable rehearsal

1. Obtain the historical source checkout at
   `15472594da57da715785c1e812a1716d0b512829` and target staging checkout
   at `0f3ed34cda21f2084b56ab846a5b38d54cbaf74a`. Build the old
   runtime using its lockfile; obtain or build the traceable staging binary.
2. On a new private PostgreSQL instance listening only on loopback,
   start the historical runtime on a scratch database. Give it only
   synthetic records and verify a historical run with the app. Stop the
   instance writer and make a backup of the DB and its filesystem ledger.
3. Restore the backup to `aigov_bridge_legacy`. Create a separate empty
   database `aigov_bridge_candidate` and let the staging binary apply its
   eleven native migrations to it. Verify readiness, then stop both
   runtimes before copying. The operator's connection credentials belong in
   private libpq configuration; do not put generated raw tokens or DB
   passwords on a command line, in the repo or into the report.
4. Install `psycopg[binary]==3.3.10` in a scratch venv, then run:

```sh
python examples/operations-historical-bridge/bridge.py \
  --port YOUR_LOCAL_SCRATCH_PORT \
  --legacy-repo /scratch/pinned-legacy --staging-repo /scratch/pinned-staging
```

The default is read-only and prints only scope, counts and outcome, never
row values, hashes of keys or credentials. Append `--commit-disposable`
only for a reviewed test candidate. A repeat on exactly equal data returns
`ALREADY_EQUAL`. An existing conflicting/partially populated target is
refused; the transaction does not overwrite customer metadata. A standby
source should be restored separately and kept available: no writes to it are
performed by the bridge and neither migration history is changed.

5. Restore the quiesced historical ledger to a separate directory for the
   target runtime. Verify exact file equality before starting the target;
   after start, use normal documented endpoints to verify readiness, prior
   event count, event-content digest, chain-head digest, valid and revoked
   test tokens, and rollback by restarting the historical build against
   its restored copy. Do not write to the candidate until rollback and
   retention requirements are understood. An absolute ledger-path change
   may change the whole re-export bundle digest without changing event or
   chain hashes.

## What must remain separate

- A pass here is evidence for one synthetic legacy-to-clean-target bridge on
  these pinned versions. It does not repair or permit the in-place path.
- Verify historical signed ZIPs as their original bytes. HTTP ledger-chain
  verification in this rehearsal is not a fresh export signature.
- Do not use this sample for customer cutover. Production planning still
  needs reproducible evidence for both divergent lineages and fresh
  installs, data reconciliation beyond these tables, access review,
  explicit cutover ownership, backup retention and a tested rollback window.

## Verified isolated run

[Rehearsal result](rehearsal-result.json) records the observed controls on
PostgreSQL 17.12. The two binaries executed HTTP readiness and ledger
operations on private loopback. The target binary came from the pinned
[CI artifact](https://github.com/AIGovDev/aigov-core/actions/runs/50297464910/artifacts/17226093203).
The historical binary was built from its locked source with Rust 1.100.1.
Only synthetic data was written, and both application and database
processes were shut down after the test. The dry run, repeat, refusal on
conflicting data, and rollback were all exercised. The historical in-place
upgrade remains blocked and no production cutover was tested.
