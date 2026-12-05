# External-host fault tests (T13 harness)

Status: harness and scenarios implemented and unit-tested locally. Not run against separate hosts. T13 stays open until the run below passes on provisioned hosts.

## Enabling a run (all required, fail-closed)
- `AIGOV_TEST_EXTERNAL_DESTRUCTIVE=yes-disposable-test-resources`
- `AIGOV_TEST_EXTERNAL_SSH_HOSTS=core-a=<user>@<private-ip>,core-b=<user>@<private-ip>,etcd-c=<user>@<private-ip>` (at least three distinct hosts)
- `AIGOV_TEST_EXTERNAL_HOSTS=http://<core-a-ip>:8080,http://<core-b-ip>:8080`
- `AIGOV_TEST_EXTERNAL_DB_URL=postgresql://<test-role>:<pw>@<private-db-ip>:5432/<name containing test>?sslmode=require`
- `AIGOV_TEST_SSH_KEY=<path to a per-run private key>`
- `AIGOV_TEST_EXTERNAL_AGENT_KEY`, `AIGOV_TEST_EXTERNAL_PAIRS=approval:call` (one per consuming test)
- `AIGOV_TEST_EXTERNAL_RUN_ID` (optional)

Run: `python3 scripts/infra/external/run_external_validation.py`. It refuses before any action if the guard fails. Output: `artifacts/external-faults/` with `evidence.jsonl` (hash chain), `pytest.log`, `manifest.json`.

## Host requirements the tests assume
- Each etcd member runs as a systemd unit named `aigov-test-etcd-<member>.service` (members m2 on core-b and m3 on etcd-c for the quorum-loss test). The unit names are the only ones the transport allows to start or stop.
- Partition rules are `iptables -A/-D INPUT ... -m comment --comment aigov-test -j DROP`, removed by exact reversal.
- Machine identity is recorded at the start of every run (`uname -a`, `boot_id`, `date -u`).

## What the scenarios assert
- Partition on core-b: four concurrent authorizations through the Core URLs yield exactly one authorization.
- Quorum loss (m2 and m3 stopped): a new authorization is refused; after restart, authorization resumes within 90 s.
- Replay of the same consequential event on another host returns the same authorization.
- Preservation: `ledger_events` and `issued_authorizations` row counts do not decrease across a fault cycle.
- Stale primary, fencing, failover and former-primary rejoin: NOT implemented. They fail on purpose.

## Negative controls
The unit tests refuse: a missing destructive token, fewer than three hosts, public addresses (hosts, Core URLs, database), a database without `test` in its name, a database without TLS, a missing key, unlisted programs, firewall rules without the marker, and unit names outside the test prefix. The evidence chain detects a changed record.

## Rollback
The teardown fixture heals all partition rules and restarts all stopped units, even after a failed assertion. Verify with `iptables -S INPUT` on each host and `systemctl is-active aigov-test-etcd-*` after the run.
