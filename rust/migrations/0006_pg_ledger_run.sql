-- The database ledger records the run of each event, so one run's events are read by index (not by scanning a tenant).
-- Additive. Existing rows, if any, take an empty run id; the database ledger is new and no production data is in it yet
-- (see docs/architecture/multi-host-core.md, section 5, for the import of filesystem evidence).

ALTER TABLE ledger_events ADD COLUMN IF NOT EXISTS run_id text NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS ledger_events_run_idx ON ledger_events (tenant_id, run_id, seq);
