-- Signed ledger checkpoints for the database-authoritative ledger (Phase 3). Additive: creates one new table and touches none of
-- the existing ones. A checkpoint is written in the same transaction that reads the tenant's head under its lock, so it commits to
-- exactly the state it read. The signed checkpoint itself is kept as JSON; the verifier checks its signature and then the ledger.

CREATE TABLE IF NOT EXISTS ledger_checkpoints (
    tenant_id text NOT NULL CHECK (char_length(tenant_id) BETWEEN 1 AND 256),
    sequence bigint NOT NULL CHECK (sequence >= 0),
    record_count bigint NOT NULL CHECK (record_count >= 0),
    chain_head text NOT NULL CHECK (char_length(chain_head) BETWEEN 1 AND 128),
    checkpoint_json text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, sequence)
);

-- Append-only, like ledger_events: a checkpoint cannot be edited or removed through the normal database interface.
CREATE OR REPLACE FUNCTION ledger_checkpoints_refuse_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'ledger_checkpoints is append-only';
END;
$$;

DROP TRIGGER IF EXISTS ledger_checkpoints_no_update ON ledger_checkpoints;
CREATE TRIGGER ledger_checkpoints_no_update BEFORE UPDATE OR DELETE ON ledger_checkpoints
    FOR EACH ROW EXECUTE FUNCTION ledger_checkpoints_refuse_change();

DROP TRIGGER IF EXISTS ledger_checkpoints_no_truncate ON ledger_checkpoints;
CREATE TRIGGER ledger_checkpoints_no_truncate BEFORE TRUNCATE ON ledger_checkpoints
    FOR EACH STATEMENT EXECUTE FUNCTION ledger_checkpoints_refuse_change();
