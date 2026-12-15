# Multi-host ledger release gate

The canonical architecture and threat model live in [`docs/architecture/multi-host-core.md`](../architecture/multi-host-core.md). That document is authoritative for supported topology, database transaction boundaries, migration, and failure semantics.

The PostgreSQL primitive can validate caller-provided policy and registry snapshots against the durable anchors under row locks. It remains a lower-level prototype: the HTTP policy and authorization lifecycle still uses the filesystem ledger and does not call the anchored append path.

Keep the Helm deployment at one replica. Do not enable multi-host operation until the database path is wired through authorization, verification, exports, recovery, and import; and separate-host integration tests pass with policy/key updates, retries, process termination, failover, and partitions.
