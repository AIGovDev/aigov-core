-- Verified authorization revocations, per tenant (Phase 4). Append-only: a revocation cannot be edited or removed through the normal
-- database interface. Each row is the signed revocation artifact as it was verified; readers verify it again against their trust root.

CREATE TABLE IF NOT EXISTS authorization_revocations (
    tenant_id text NOT NULL CHECK (char_length(tenant_id) BETWEEN 1 AND 256),
    revocation_id text NOT NULL CHECK (char_length(revocation_id) BETWEEN 1 AND 256),
    revocation_json text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, revocation_id)
);

CREATE OR REPLACE FUNCTION authorization_revocations_refuse_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'authorization_revocations is append-only';
END;
$$;

DROP TRIGGER IF EXISTS authorization_revocations_no_update ON authorization_revocations;
CREATE TRIGGER authorization_revocations_no_update BEFORE UPDATE OR DELETE ON authorization_revocations
    FOR EACH ROW EXECUTE FUNCTION authorization_revocations_refuse_change();

DROP TRIGGER IF EXISTS authorization_revocations_no_truncate ON authorization_revocations;
CREATE TRIGGER authorization_revocations_no_truncate BEFORE TRUNCATE ON authorization_revocations
    FOR EACH STATEMENT EXECUTE FUNCTION authorization_revocations_refuse_change();
