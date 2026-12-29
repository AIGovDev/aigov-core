# Grafana integration verification

## Scope

PR #733 adds an optional self-hosted Prometheus and Grafana Compose overlay,
provisioned dashboard, smoke checker and CI workflow. Core authorization,
ledger semantics and existing production configuration are unchanged.

## Risks and boundaries

The example uses development credentials from the base Compose file and
loopback host ports. Do not expose the metrics endpoint or database publicly.
Dashboard telemetry cannot establish authorization or ledger integrity.
The Grafana admin password must be supplied locally. No commercial plugin,
cloud subscription or external data export is configured.

## Verification

The example's two static tests passed against staging base `fbae729`.
A native smoke run with Prometheus 3.5.0 and Grafana 12.1.1 returned data for
all eight queries. The Core binary came from a separate checkout and ran
without PostgreSQL.

The Compose workflow passed on commit `db34549e6b7d7ee252b8b9143a328820936694c1`,
including configuration validation, startup and live queries with PostgreSQL.
See [CI run 52366620535](https://github.com/AIGovDev/aigov-core/actions/runs/52366620535).
This report-only follow-up requires the checks to run again.

## Evaluation gate

The PR's required checks must pass on its current head before integration.

## Human approval gate

Pending normal repository review. No approval or merge is asserted.
