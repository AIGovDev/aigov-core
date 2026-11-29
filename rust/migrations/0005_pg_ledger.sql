-- Database-authoritative ledger (see docs/architecture/multi-host-core.md). Additive: creates new tables and touches none
-- of the existing ones. The record format is the file ledger's: record_hash = sha256(prev_hash || "\n" || event_json), with
-- the genesis head "GENESIS", so the existing chain verifier and exports apply unchanged.

CREATE TABLE IF NOT EXISTS ledger_heads (
    tenant_id text PRIMARY KEY CHECK (char_length(tenant_id) BETWEEN 1 AND 256),
    seq bigint NOT NULL CHECK (seq >= 0),
    head_hash text NOT NULL CHECK (char_length(head_hash) BETWEEN 1 AND 128),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ledger_events (
    tenant_id text NOT NULL,
    seq bigint NOT NULL CHECK (seq >= 1),
    event_id text NOT NULL CHECK (char_length(event_id) BETWEEN 1 AND 512),
    prev_hash text NOT NULL,
    record_hash text NOT NULL CHECK (record_hash ~ '^[0-9a-f]{64}$'),
    event_json text NOT NULL,
    event_type text NOT NULL,
    appended_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, seq),
    UNIQUE (tenant_id, event_id)
);

-- One consumption per approval, per tenant. The unique key is the single-use gate.
CREATE TABLE IF NOT EXISTS approval_consumptions (
    tenant_id text NOT NULL,
    approval_event_id text NOT NULL,
    consumed_by_seq bigint NOT NULL CHECK (consumed_by_seq >= 1),
    consumed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, approval_event_id)
);

-- The authorization issued for an event, stored so a retry of the same event returns it without a second consumption.
CREATE TABLE IF NOT EXISTS issued_authorizations (
    tenant_id text NOT NULL,
    event_id text NOT NULL,
    authorization_json text NOT NULL,
    issued_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, event_id)
);

-- Append-only: the event history cannot be edited or removed through the normal database interface.
CREATE OR REPLACE FUNCTION ledger_events_refuse_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'ledger_events is append-only';
END;
$$;

DROP TRIGGER IF EXISTS ledger_events_no_update ON ledger_events;
CREATE TRIGGER ledger_events_no_update BEFORE UPDATE OR DELETE ON ledger_events
    FOR EACH ROW EXECUTE FUNCTION ledger_events_refuse_change();

DROP TRIGGER IF EXISTS ledger_events_no_truncate ON ledger_events;
CREATE TRIGGER ledger_events_no_truncate BEFORE TRUNCATE ON ledger_events
    FOR EACH STATEMENT EXECUTE FUNCTION ledger_events_refuse_change();
