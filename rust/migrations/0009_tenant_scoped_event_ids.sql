-- Tenant-scoped event identifiers.
--
-- Migration 0007 added a GLOBAL unique index on ledger_events(event_id). That let one tenant reserve an event identifier that
-- another tenant then could not use, and the append path looked duplicates up across all tenants to match.
--
-- The per-tenant constraint UNIQUE (tenant_id, event_id) from 0005 is the intended rule. This migration removes the global index
-- and changes nothing else. It is additive in effect: it only drops an index, so no row is changed, and every existing record
-- remains valid because the per-tenant constraint already held for it. Migration 0007 is not edited, so its recorded checksum stays
-- valid for deployments that applied it.

DROP INDEX IF EXISTS ledger_events_event_id_global;
