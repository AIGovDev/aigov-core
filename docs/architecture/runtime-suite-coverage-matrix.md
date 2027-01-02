# Runtime integration suite: assertion-to-test coverage matrix

Scope: `rust/tests/runtime_core_integration.rs`, test `runtime_ingest_projection_verdict_export_suite`, before and after the
split approved for the architectural separation. Every assertion group of the original suite is listed with its disposition.
Line numbers refer to the original file at commit `dd53f985`.

Dispositions:

- **KEEP-FS**: remains in `runtime_core_integration.rs` (filesystem ledger, no promotion).
- **KEEP-FS (promotion-free set)**: remains, but its events are the promotion-free golden events (`pre_promotion_events`):
  the same governance chain without `human_approved` and `model_promoted`.
- **RETIRED → REPLACED**: the legacy promotion path is retired by the contract. The old expectation is replaced by a new
  invariant, and the retired path's refusal is tested explicitly.
- **MOVED-PG**: the promotion lifecycle assertion, now in the PostgreSQL hybrid suite
  (`compliance-engine/rust/tests/runtime_promotion_hybrid_pg.rs`, against a real Core process).

| # | Original lines | Invariant | Disposition | Where it is covered after the split |
|---|---|---|---|---|
| 1 | 254–309 | Health, status (runtime version, configuration, readiness components), readiness probe checks, no tenant ledger probe, empty ledger at start, metrics | KEEP-FS | `runtime_core_integration.rs` |
| 2 | 310–325 | An identical retry returns the committed record marked duplicate with the same hash; a different request under the same event id is `DUPLICATE_EVENT_ID` 409 | KEEP-FS | `runtime_core_integration.rs`; the promotion-level duplicate is also asserted in `runtime_promotion_hybrid_pg.rs` |
| 3 | 326–332 | Append-only chain verifies (`GET /verify`) | KEEP-FS | `runtime_core_integration.rs` |
| 4 | 333–345 | VALID verdict from the legacy chain (`human_approved` + `model_promoted` with `approved_human_event_id`) | RETIRED → REPLACED | Legacy refusal: `runtime_core_integration.rs` (new test: the promotion is refused `HYBRID_REQUIRES_POSTGRES`, nothing is recorded, verdict is not VALID). New invariant, VALID only from a hybrid authorization: `runtime_promotion_hybrid_pg.rs` |
| 5 | 346–366 | INVALID verdict on a failed evaluation | KEEP-FS | `runtime_core_integration.rs` |
| 6 | 367–384 | BLOCKED verdict on discovery only | KEEP-FS | `runtime_core_integration.rs` |
| 7 | 385–434 | External trace identifiers are correlation metadata, not governance approval; the export reflects the receipt | KEEP-FS | `runtime_core_integration.rs` |
| 8 | 435–447 | Tenant isolation: another tenant's key cannot read the run (`ok` false) | KEEP-FS | `runtime_core_integration.rs`; the promotion-level isolation is in `runtime_promotion_hybrid_pg.rs` |
| 9 | 448–478 | Export schema (`aigov.audit_export.v1`), `ok`, and hash parity with the log chain | KEEP-FS (promotion-free set) | `runtime_core_integration.rs`; on a hybrid promotion run: `runtime_promotion_hybrid_pg.rs` |
| 10 | 479–506 | Bundle reconstruction parity: the bundle's events equal the export's events by id and type | KEEP-FS (promotion-free set) | `runtime_core_integration.rs` |
| 11 | 507–528 | Replay validation on the exported document: content hash ok, replayed event count equals the ingested count, lineage present | KEEP-FS (promotion-free set) | `runtime_core_integration.rs` |
| 12 | 529–655 | Provider-neutral invocation evidence survives export and does not change deterministic replay when the provider backend changes; tampered export detected | KEEP-FS (promotion-free set) | `runtime_core_integration.rs` |

## New invariants (added by the split)

| # | Invariant | Test |
|---|---|---|
| N1 | A legacy promotion (`model_promoted` citing a human approval, no hybrid authorization) is refused on the filesystem backend with `HYBRID_REQUIRES_POSTGRES` (409), nothing is recorded, and the run's verdict is not VALID | `runtime_core_integration.rs` |
| N2 | A legacy promotion is refused on PostgreSQL with `HYBRID_AUTHORIZATION_REQUIRED` and nothing is recorded | `runtime_promotion_hybrid_pg.rs` |
| N3 | A promotion with a hybrid authorization and approval yields the VALID verdict, the export carries the promotion, and the export's hash matches the promotion's receipt | `runtime_promotion_hybrid_pg.rs` |
| N4 | The same promotion replayed is `DUPLICATE_EVENT_ID`; a second promotion on the same approval is `APPROVAL_CONSUMED`; exactly one promotion is recorded | `runtime_promotion_hybrid_pg.rs` (also `hybrid_promotion_e2e_pg.rs`) |
| N5 | Another tenant's key cannot see a hybrid promotion run (no VALID, export not ok) | `runtime_promotion_hybrid_pg.rs` |

## Coverage accounting

Every original assertion group has exactly one primary home after the split (rows 1–12), and the one retired expectation (row 4)
is replaced by N1 and N3 and does not disappear. No assertion is weakened: the promotion-free set keeps the same comparisons, only
over a chain that the contract still permits on the filesystem backend.
