-- Trust-file anchoring for the key registry (R-7; see python/aigov_py/trusted/registry_anchor.py).
--
-- The anchor row additionally records the anchored trust file: its version and the SHA-256 digest of its canonical JSON.
-- Both are set only by a root-signed trust_anchor event in the log, in the same compare-and-swap as the head.
--
-- Compatibility: existing rows get version 0 and a NULL digest. That is the legacy state, which readers accept until the
-- owner anchors the trust file. Nothing is rewritten and no existing value changes.
--
-- Rollback protection is enforced by the writers (they refuse a lower version or a different digest at the same version)
-- and checked by readers against the log. The constraints here only keep the stored values well-formed.

ALTER TABLE key_registry_anchor
    ADD COLUMN IF NOT EXISTS trust_version BIGINT NOT NULL DEFAULT 0 CHECK (trust_version >= 0);

ALTER TABLE key_registry_anchor
    ADD COLUMN IF NOT EXISTS trust_digest TEXT NULL
    CHECK (trust_digest IS NULL OR trust_digest ~ '^[0-9a-f]{64}$');

-- A digest is present exactly when the trust file has been anchored (version > 0).
DO $$
BEGIN
    ALTER TABLE key_registry_anchor
        ADD CONSTRAINT key_registry_anchor_trust_pair
        CHECK ((trust_version = 0 AND trust_digest IS NULL) OR (trust_version > 0 AND trust_digest IS NOT NULL));
EXCEPTION
    WHEN duplicate_object THEN NULL;
END
$$;
