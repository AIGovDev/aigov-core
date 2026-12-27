# Local validation — 2026-12-27

Review baseline: staging `a088a33dbfdc5c4125a034b6b35bd9bee056486d`.
Runtime under test: actual public Core CI build
`b5c898ec5218e21e39a0e42031c149a6f3a33e9d` (not the staging head).
Core binary SHA256 `1e22e22af1af6a5fcbd91b9b0c2cec72db2beb8570801353444b49a4990606c9`.
SDK wheel SHA256 `1fd76e29a0939eba7ef600a7da6c5d57838634b799087f737863550e4b25302f`.

Environment: Linux x86-64, Python 3.12.16, PostgreSQL 17.12. The launcher
uses an empty database initialized for the run, a new credential set, an isolated
venv and no pip cache. The test did not require a live model or paid service.

| Test | Result |
|---|---|
| Direct native test, SDK installed in a fresh venv | 4/4 cases, 22/22 checks |
| One-command initial uncached dependency install and run | 23.189 s |
| One-command with exact dependency constraints, uncached install and run | 22.158 s, 4/4 cases, 22/22 checks |
| Tampered SDK wheel | Rejected before setup (exit 1) |
| Optimized Python | Rejected (exit 1) |
| Bash syntax / Python compile | Passed |

Measured script wall time includes wheel hash checks, venv creation, dependency
installation, initialization, execution and cleanup. It excludes prerequisites
and CI artifact retrieval. No claim is made for a cold Rust build, macOS, Windows,
or a Docker run. The downloadable CI build has limited retention; longer-term
anonymous access requires a reviewed release asset or equivalent distribution.

Observed results for the constrained install:

```jsonl
{"case": "rejected", "decision": "DENY", "evidence_checks": 4, "executed": false, "observed_effects": 0, "observed_state": "pending", "reason": "approval_not_approved", "receipt_recorded": false}
{"case": "approved", "decision": "ALLOW", "evidence_checks": 7, "executed": true, "observed_effects": 1, "observed_state": "resolved", "reason": "accepted", "receipt_recorded": true}
{"case": "approved_noop", "decision": "ALLOW", "evidence_checks": 7, "executed": true, "observed_effects": 0, "observed_state": "resolved", "reason": "accepted", "receipt_recorded": true}
{"case": "core_unavailable", "decision": "INDETERMINATE", "evidence_checks": 4, "executed": false, "observed_effects": 0, "observed_state": "resolved", "reason": "core_unavailable:TransportError", "receipt_recorded": false}
{"core_commit": "b5c898ec5218e21e39a0e42031c149a6f3a33e9d", "elapsed_seconds": 0.79, "evidence_checks": 22, "scenarios": 4, "status": "PASS"}
```
