# Configured operator doctor

## Evaluation gate

The native package exposes opt-in `aigov doctor --config FILE`, leaving
existing `doctor`/preflight aliases unchanged. Configuration errors stop all
probes. Core health and reported exact build revision are separate checks.
The optional PostgreSQL probe reports its own outcome, suppresses raw
errors, and executes only read-only `SELECT 1` with deadlines. It tests the
connection operator-selected libpq settings point to, not the database
configuration inside Core.

All 16 focused package CLI tests passed in a local run. They cover invalid config and secret non-disclosure, loopback
GET /health including revision mismatch, missing revision and no redirect,
PostgreSQL process outcome mapping with a test double, and unchanged legacy
dispatch. Running against production or an arbitrary third-party system is not
part of this change.

## Human approval gate

No deployment or database migration. Database diagnostics require the
operator to opt in and choose the authorized libpq destination. The CI and
normal review gates must pass; this is not a compliance determination.
