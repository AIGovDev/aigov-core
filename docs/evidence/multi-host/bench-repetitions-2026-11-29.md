# Benchmark repetitions (3 runs, same host and conditions)

Raw per-run results: `docs/evidence/multi-host/repetitions/rep1..rep3/*.json` (one file per workload per run). Median, range, and coefficient of variation over the three runs. Accounting: in every run except the kill-one workload, records added to the database equal accepted responses. In the kill-one workload each run has exactly one extra record: a transaction committed inside the killed instance whose response was lost (the chains verify in all runs).

| Workload | Instances | Tenants | Median accepted req/s (n=3) | Range | CV | Median p95 ms | Median p99 ms | Max refusal rate | Accounting matches |
|---|---|---|---|---|---|---|---|---|---|
| filesystem | 1 | 1 | 48.5 | 46.4 – 49.0 | 2.3% | 835.04 | 864.77 | 0.0 | True |
| pg-eight-tenants | 1 | 8 | 809.1 | 217.9 – 993.4 | 49.1% | 58.0 | 100.74 | 0.0 | True |
| pg-eight-tenants | 2 | 8 | 534.7 | 277.5 – 836.8 | 41.6% | 147.24 | 251.09 | 0.0 | True |
| pg-eight-tenants | 4 | 8 | 590.8 | 182.3 – 613.2 | 42.9% | 174.69 | 286.66 | 0.0 | True |
| pg-eight-tenants | 8 | 8 | 416.8 | 164.4 – 706.6 | 51.6% | 337.54 | 513.2 | 0.0 | True |
| pg-kill-one | 4 | 8 | 417.4 | 337.6 – 505.4 | 16.3% | 206.52 | 325.57 | 0.1584 | False |
| pg-single-tenant | 1 | 1 | 220.4 | 77.4 – 290.2 | 45.2% | 230.15 | 454.8 | 0.0 | True |
| pg-single-tenant | 2 | 1 | 247.5 | 50.6 – 266.1 | 51.8% | 248.33 | 347.04 | 0.0 | True |
| pg-single-tenant | 4 | 1 | 238.1 | 90.5 – 265.4 | 38.8% | 313.45 | 378.08 | 0.0 | True |
| pg-single-tenant | 8 | 1 | 185.8 | 25.4 – 221.4 | 59.1% | 474.12 | 628.24 | 0.0 | True |
