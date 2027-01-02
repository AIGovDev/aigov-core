-- The trust manifest's freshness anchor and its transition record (docs/architecture/adr-trust-manifest.md, sections 4 and 11).
-- trust_anchor holds one row: the last accepted manifest version and digest. trust_transitions is append-only: one row per accepted
-- transition (bootstrap or advance; a reset is a later unit). The database itself refuses a lowering of the version unless a reset
-- sets aigov.trust_reset in its own transaction, so a broken caller cannot move the anchor backwards.

CREATE TABLE IF NOT EXISTS trust_anchor (
    singleton smallint PRIMARY KEY CHECK (singleton = 1),
    version bigint NOT NULL CHECK (version >= 1),
    digest text NOT NULL CHECK (char_length(digest) = 64 AND digest ~ '^[0-9a-f]{64}$'),
    accepted_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS trust_transitions (
    seq bigserial PRIMARY KEY,
    kind text NOT NULL CHECK (kind IN ('bootstrap', 'advance', 'reset')),
    version bigint NOT NULL CHECK (version >= 1),
    digest text NOT NULL CHECK (char_length(digest) = 64 AND digest ~ '^[0-9a-f]{64}$'),
    previous_digest text NULL CHECK (previous_digest IS NULL OR (char_length(previous_digest) = 64 AND previous_digest ~ '^[0-9a-f]{64}$')),
    actor text NOT NULL CHECK (char_length(actor) BETWEEN 1 AND 256),
    reason text NOT NULL CHECK (char_length(reason) BETWEEN 1 AND 1024),
    recorded_at timestamptz NOT NULL DEFAULT now()
);

CREATE OR REPLACE FUNCTION trust_transitions_refuse_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'trust_transitions is append-only';
END;
$$;

DROP TRIGGER IF EXISTS trust_transitions_no_update ON trust_transitions;
CREATE TRIGGER trust_transitions_no_update BEFORE UPDATE OR DELETE ON trust_transitions
    FOR EACH ROW EXECUTE FUNCTION trust_transitions_refuse_change();

DROP TRIGGER IF EXISTS trust_transitions_no_truncate ON trust_transitions;
CREATE TRIGGER trust_transitions_no_truncate BEFORE TRUNCATE ON trust_transitions
    FOR EACH STATEMENT EXECUTE FUNCTION trust_transitions_refuse_change();

CREATE OR REPLACE FUNCTION trust_anchor_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' OR TG_OP = 'TRUNCATE' THEN
        RAISE EXCEPTION 'trust_anchor cannot be deleted';
    END IF;
    IF NEW.version < OLD.version AND coalesce(current_setting('aigov.trust_reset', true), '') <> 'on' THEN
        RAISE EXCEPTION 'trust_anchor version cannot decrease outside a reset';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trust_anchor_guard_update ON trust_anchor;
CREATE TRIGGER trust_anchor_guard_update BEFORE UPDATE ON trust_anchor
    FOR EACH ROW EXECUTE FUNCTION trust_anchor_guard();

DROP TRIGGER IF EXISTS trust_anchor_guard_delete ON trust_anchor;
CREATE TRIGGER trust_anchor_guard_delete BEFORE DELETE ON trust_anchor
    FOR EACH ROW EXECUTE FUNCTION trust_anchor_guard();

DROP TRIGGER IF EXISTS trust_anchor_guard_truncate ON trust_anchor;
CREATE TRIGGER trust_anchor_guard_truncate BEFORE TRUNCATE ON trust_anchor
    FOR EACH STATEMENT EXECUTE FUNCTION trust_anchor_guard();
