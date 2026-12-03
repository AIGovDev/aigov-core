-- Idempotency and database-authoritative time.
-- request_digest: sha256 of the request as the caller submitted it (before Core stamps fields). A retry is the same request only if
--   the digest, the tenant, and the principal all match.
-- principal_id: the authenticated principal that recorded the event (empty when the deployment has no principal configuration).
-- issued_authorizations.expires_at: computed from the database clock at the linearization point, not from any host clock.
-- The global event id index: an event id identifies one record across all tenants, so a retry under another tenant is refused
--   without disclosing the stored record.
-- Additive. Existing rows (none in production; see docs/reports/multi-host-core-integration-2026-11-29.md) take empty values.

ALTER TABLE ledger_events ADD COLUMN IF NOT EXISTS request_digest text NOT NULL DEFAULT '';
ALTER TABLE ledger_events ADD COLUMN IF NOT EXISTS principal_id text NOT NULL DEFAULT '';
ALTER TABLE issued_authorizations ADD COLUMN IF NOT EXISTS expires_at timestamptz;
ALTER TABLE issued_authorizations ADD COLUMN IF NOT EXISTS principal_id text NOT NULL DEFAULT '';
CREATE UNIQUE INDEX IF NOT EXISTS ledger_events_event_id_global ON ledger_events (event_id);
