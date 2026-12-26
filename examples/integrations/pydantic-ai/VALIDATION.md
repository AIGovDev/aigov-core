# Verified local results — 26 December 2026

**Nine native integration cases passed twice**, each run against a fresh PostgreSQL 17.12 fixture database. The native Pydantic AI pause/resume API and the signed Rust Core authorization/executor were used; no mocked Core or model-provider call. Normalized result reports were **byte-identical**, SHA-256 `60f848179d812c9acd9dc6b035de2906aed088637c8964e3013a12d2bb890464`. See [results.json](results.json).

Runtime provenance:

- Core base staging revision: `91fe058cf9df44a9b85f0348c59ae8dc7dc69ffd`.
- Prebuilt Rust executable from the project's [reproducible-build GitHub Actions run 51625865546](https://github.com/AIGovDev/aigov-core/actions/runs/51625865546), artifact 17783139163, PR head `b5c898ec5218e21e39a0e42031c149a6f3a33e9d`. PR head and staging share Git tree `72694ade6b4f9f3acae7c772772ca5cb3abe33ef` exactly; artifact SHA256SUMS was verified; binary SHA-256 `1e22e22af1af6a5fcbd91b9b0c2cec72db2beb8570801353444b49a4990606c9`. The current test did not locally rebuild the Rust compiler/binary.
- Python 3.12.16; Pydantic AI Slim 2.83.0; Pydantic 2.14.4; PostgreSQL 17.12 (Debian 17.12-0+deb13u1); Pytest 9.2.0; Ruff 0.17.8.
- 4/4 SDK-only negative tests passed; Ruff lint and format passed.
- A first local binary-only run reached the cleanup helper and failed because the shared launcher calls Docker during teardown even in binary mode. The example now terminates and reaps only its own launched Core process. Both subsequent complete runs passed and shut down PostgreSQL after the run. The shared launcher was not changed.

| Case | Actual Core decision / reason | Receipt count | Independently observed effects |
|---|---|---:|---:|
| Native framework decline | Not submitted | 0 | 0 |
| Approved | ALLOW / accepted | 1 | 1 |
| Authorized no-op | ALLOW / accepted | 1 | 0 |
| Framework approval without Core review | DENY / policy_violation | 0 | 0 |
| Core review rejected | DENY / approval_not_approved | 0 | 0 |
| Framework override of approved arguments | DENY / approval_linkage_mismatch | 0 | 0 |
| Revoked Core approval | DENY / approval_revoked | 0 | 0 |
| Core unavailable on resume | INDETERMINATE / core_unavailable:TransportError | 0 | 0 |
| Replayed resume | ALLOW then DENY / approval_already_consumed | 1 | 1 |

All run-level checks returned by the real Core-backed verification API and offline verifier passed; the report records 4 checks in no-token cases and 7 when one authorization was issued. Separate SQLite reads verify precisely the synthetic ticket state and effect count. The normalized report intentionally excludes credentials and generated IDs.

No upstream approval, external adoption, production deployment, adaptive model performance, crash recovery or unsupported safety guarantee follows from these results. See [README.md](README.md) for reproduction and limits.
