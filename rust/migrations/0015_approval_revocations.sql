-- Verified approval revocations, per tenant (approval revocation, aigov.approval_revocation.v1). Append-only, with the same
-- guards as authorization_revocations. Each row is the signed artifact as it was verified; readers verify it again.
-- A revocation is ordered with consumption by the tenant's ledger head lock (see pg_ledger::append_stamped and
-- pg_authorization::record_approval_revocation).

CREATE TABLE IF NOT EXISTS approval_revocations (
    tenant_id text NOT NULL CHECK (char_length(tenant_id) BETWEEN 1 AND 256),
    revocation_id text NOT NULL CHECK (char_length(revocation_id) BETWEEN 1 AND 256),
    revocation_json text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, revocation_id)
);

CREATE OR REPLACE FUNCTION approval_revocations_refuse_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'approval_revocations is append-only';
END;
$$;

DROP TRIGGER IF EXISTS approval_revocations_no_update ON approval_revocations;
CREATE TRIGGER approval_revocations_no_update BEFORE UPDATE OR DELETE ON approval_revocations
    FOR EACH ROW EXECUTE FUNCTION approval_revocations_refuse_change();

DROP TRIGGER IF EXISTS approval_revocations_no_truncate ON approval_revocations;
CREATE TRIGGER approval_revocations_no_truncate BEFORE TRUNCATE ON approval_revocations
    FOR EACH STATEMENT EXECUTE FUNCTION approval_revocations_refuse_change();
