-- Append-only history of accepted policy revisions, recorded by the database clock.
--
-- The anchor (`policy_revision_anchor`) holds only the current revision and is overwritten as it advances. This
-- table keeps the time each revision was first accepted. Historical verification uses that trusted time, never a
-- signer-claimed creation time. Rows are never updated or deleted: a trigger refuses both.
--
-- Additive only: this migration creates one table and one trigger and touches no existing table.
CREATE TABLE IF NOT EXISTS policy_revision_history (
    policy_id text NOT NULL CHECK (char_length(policy_id) BETWEEN 1 AND 256),
    revision bigint NOT NULL CHECK (revision >= 0),
    digest_sha256 text NOT NULL CHECK (digest_sha256 ~ '^[0-9a-f]{64}$'),
    accepted_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (policy_id, revision)
);

CREATE OR REPLACE FUNCTION policy_revision_history_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'policy_revision_history is append-only';
END;
$$;

DROP TRIGGER IF EXISTS policy_revision_history_no_rewrite ON policy_revision_history;
CREATE TRIGGER policy_revision_history_no_rewrite
    BEFORE UPDATE OR DELETE ON policy_revision_history
    FOR EACH ROW EXECUTE FUNCTION policy_revision_history_append_only();
