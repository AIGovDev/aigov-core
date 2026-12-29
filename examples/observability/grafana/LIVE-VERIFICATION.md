# Local live verification

On 28 December 2026, the example was checked with native processes using
Prometheus 3.5.0 and Grafana 12.1.1 from their official release archives.
Archive SHA-256 checks matched the published checksums.

The run used an existing AIGov audit binary from a separate local checkout.
Its correspondence to this example's base commit was not independently
verified. The audit process ran in development mode without PostgreSQL.
This verifies the metrics-to-dashboard path under those conditions.

The Compose hostnames and mounted provisioning paths were translated to
loopback addresses and local paths for the native run. The scrape interval
was shortened to one second. The example's smoke checker passed, the
Grafana API returned the provisioned Prometheus data source and eight-panel
dashboard, and all eight PromQL expressions returned HTTP 200 with a series.
The counters could be zero and no evidence-ingest workload was exercised.

Docker and Docker Compose were unavailable, so container builds, networking
and the exact Compose configuration were not tested. The live processes
were stopped after verification.
