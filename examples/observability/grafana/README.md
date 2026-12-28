# AIGov Core with Prometheus and Grafana

This optional, self-hosted example scrapes the Core audit service's `/metrics`
endpoint and provisions the AIGov Core Runtime dashboard in Grafana. It uses
the bundled Prometheus data source. No Grafana Cloud account, commercial
plugin, signing agreement or subscription is needed for this example.

## Run locally

From the repository root, with Docker Engine and Docker Compose installed:

```bash
read -r -s -p 'Local Grafana admin password: ' GRAFANA_ADMIN_PASSWORD
echo
export GRAFANA_ADMIN_PASSWORD
docker compose -p aigov-grafana-demo \
  -f docker-compose.yml -f examples/observability/grafana/compose.yml \
  up --build -d
```

Open [Grafana](http://127.0.0.1:3000) as `admin` with the password you entered.
The dashboard is in the AIGov folder. [Prometheus targets](http://127.0.0.1:9090/targets)
shows whether the `aigov-core` scrape is up. The Core health endpoint is at
[127.0.0.1:8088/health](http://127.0.0.1:8088/health).

The overlay uses paths relative to the root Compose file. The project name
isolates demo volumes from other Compose projects. Ports 3000, 9090 and 8088
must be available locally. The base Compose configuration uses development
credentials and is intended for local use only.

The dashboard shows scrape availability, accepted evidence count, HTTP request and error
rates, evidence ingestion rates, mean HTTP latency and decision trace rates.
Counters may remain zero until traffic arrives. Rate panels need multiple scrapes,
and latency is undefined when there are no observations. Scrape availability
alone does not establish governance correctness or evidence integrity.

For an automated local smoke check, keep the password exported and run

```bash
python3 examples/observability/grafana/smoke.py
```

This checks the live scrape and the provisioned dashboard using the local
Grafana admin account. If an existing Grafana volume retains a different
password, use that password for the check.

## Stop

```bash
GRAFANA_ADMIN_PASSWORD=unused docker compose -p aigov-grafana-demo \
  -f docker-compose.yml -f examples/observability/grafana/compose.yml down
unset GRAFANA_ADMIN_PASSWORD
```

Named volumes remain after stopping. Remove them only if you intend to delete
the demo database and dashboard settings.

## Boundaries

Prometheus and Grafana are bound to loopback on the host. The example uses
the internal Compose network for scraping and queries. Do not expose the
unauthenticated metrics endpoint or development database to the internet.
For production, configure network access, TLS, authentication, secrets,
retention and backups according to your deployment policy. The dashboard
provides operational telemetry and does not replace the audit ledger.
