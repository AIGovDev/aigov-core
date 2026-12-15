-- Per-tenant cutover state: the history of whether a tenant's ledger is served from this database or has been retired back to the
-- filesystem. Append-only. The latest row is the state. A retired tenant is never served from the database again: the database
-- copy is left in place (it is evidence), and a re-migration of that tenant is refused. See docs/operations/multi-host-migration.md.
CREATE TABLE IF NOT EXISTS tenant_cutover_log (
    tenant_id TEXT NOT NULL,
    seq BIGINT NOT NULL CHECK (seq >= 1),
    state TEXT NOT NULL CHECK (state IN ('database', 'retired')),
    reason TEXT NOT NULL DEFAULT '',
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, seq)
);

CREATE OR REPLACE FUNCTION tenant_cutover_log_append_only() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'tenant_cutover_log is append-only';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS tenant_cutover_log_no_update ON tenant_cutover_log;
CREATE TRIGGER tenant_cutover_log_no_update BEFORE UPDATE OR DELETE ON tenant_cutover_log
    FOR EACH ROW EXECUTE FUNCTION tenant_cutover_log_append_only();
DROP TRIGGER IF EXISTS tenant_cutover_log_no_truncate ON tenant_cutover_log;
CREATE TRIGGER tenant_cutover_log_no_truncate BEFORE TRUNCATE ON tenant_cutover_log
    FOR EACH STATEMENT EXECUTE FUNCTION tenant_cutover_log_append_only();
