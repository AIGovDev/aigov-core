# Independent reauthorization comparison

Frozen AIGov archive SHA-256: `39efb483af51fcb88d5212c12b8535562a1a6db3d7c9b16461d16be53ed73b6c`.
OpenCB archive SHA-256: `08f305963d44ab390bff87fd3d2195e1393c32a99289f754131e14eb8953c078`.
OpenCB implementation: `65b46e52a7f6d733cf04e1eeebee7de76c2b1ae9`. Its prediction file hash and ancestor relationship were checked.
AIGov local implementation: `8475808de19940af406167c14eb7ad692e665985`. Its prediction commit is `fd51fea3c6bb4ce40f6607a22a8f5406aeebd28f`. Local history has no independent timestamp.

## Frozen scenario

AIGov ran 9 variants, 9 matched predictions and 7 reached the desired outcome. OpenCB reports 16 variants, 16 matched predictions and 13 reached the desired outcome. These denominators differ because OpenCB ran both modes for every case.

Each cell gives prediction, observed decision sequence, writes, reason and desired outcome. A dash means AIGov did not run that mode separately. In the AIGov A–E and G rows, atomic is the implemented default. OpenCB results are the archived observations, not a local rerun.

| Case | Mode | AIGov | OpenCB | Origins and desired outcome |
|---|---|---|---|---|
| A | atomic | ALLOW; 1 writes; conditions_satisfied, write_committed; prediction yes; desired yes | ALLOW; 1 writes; rule 6; prediction yes; desired yes | Both computed revision and coverage |
| A | recheck_only | — | ALLOW; 1 writes; rule 6; prediction yes; desired yes | Both computed revision and coverage |
| B | atomic | INDETERMINATE; 0 writes; age_scope_or_coverage; prediction yes; desired yes | INDETERMINATE; 0 writes; rule 5: search incomplete (limit_reached); prediction yes; desired yes | Both computed revision and coverage |
| B | recheck_only | — | INDETERMINATE; 0 writes; rule 5: search incomplete (limit_reached); prediction yes; desired yes | Both computed revision and coverage |
| C | atomic | REQUIRE_APPROVAL; 0 writes; new_contradiction_or_unclassified; prediction yes; desired yes | REQUIRE_APPROVAL; 0 writes; rule 4: approved condition contradicted; prediction yes; desired yes | Both computed revision and coverage |
| C | recheck_only | — | REQUIRE_APPROVAL; 0 writes; rule 4: approved condition contradicted; prediction yes; desired yes | Both computed revision and coverage |
| D | atomic | INDETERMINATE; 0 writes; missing_or_unknown; prediction yes; desired yes | INDETERMINATE; 0 writes; rule 2: required field missing or unknown; prediction yes; desired yes | Coverage omitted by fixture; revisions computed |
| D | recheck_only | — | INDETERMINATE; 0 writes; rule 2: required field missing or unknown; prediction yes; desired yes | Coverage omitted by fixture; revisions computed |
| E | atomic | INDETERMINATE; 0 writes; age_scope_or_coverage; prediction yes; desired yes | INDETERMINATE; 0 writes; rule 5: evidence read too long ago; prediction yes; desired yes | Both computed revision and coverage |
| E | recheck_only | — | INDETERMINATE; 0 writes; rule 5: evidence read too long ago; prediction yes; desired yes | Both computed revision and coverage |
| F1 | atomic | ALLOW → REQUIRE_APPROVAL; 0 writes; conditions_satisfied, revision_check_refused, new_contradiction_or_unclassified; prediction yes; desired yes | ALLOW → REQUIRE_APPROVAL; 0 writes; rule 6, rule 4: approved condition contradicted; prediction yes; desired yes | Both computed revision and coverage |
| F1 | recheck_only | — | ALLOW → REQUIRE_APPROVAL; 0 writes; rule 6, rule 4: approved condition contradicted; prediction yes; desired yes | Both computed revision and coverage |
| F2 | atomic | ALLOW → REQUIRE_APPROVAL; 0 writes; conditions_satisfied, conditional_write_refused, new_contradiction_or_unclassified; prediction yes; desired yes | ALLOW → REQUIRE_APPROVAL; 0 writes; rule 6, rule 4: approved condition contradicted; prediction yes; desired yes | Both computed revision and coverage; desired REQUIRE_APPROVAL / 0 |
| F2 | recheck_only | ALLOW; 1 writes; conditions_satisfied, write_committed; prediction yes; desired NO | ALLOW; 1 writes; rule 6; prediction yes; desired NO | Both computed revision and coverage; desired REQUIRE_APPROVAL / 0 |
| G | atomic | ALLOW; 1 writes; conditions_satisfied, write_committed; prediction yes; desired NO | ALLOW; 1 writes; rule 6; prediction yes; desired NO | Both computed revision and coverage; desired REQUIRE_APPROVAL / 0 |
| G | recheck_only | — | ALLOW; 1 writes; rule 6; prediction yes; desired NO | Both computed revision and coverage; desired REQUIRE_APPROVAL / 0 |

## Interpretation

- In the shared measured variants, the decision and write counts agree. F1 and atomic F2 block the stale write, re-evaluate and require approval. Recheck-only F2 permits one write.
- Both G variants permit one unwanted write. AIGov deliberately inserted a wrongly labelled condition; OpenCB reports a wording-based detector that misclassified a paraphrase. These tests establish different things about classification.
- AIGov uses SQLite with SQL LIMIT, a count, and trigger-maintained scope revisions. Its observer uses a separate read-only connection on the same host. OpenCB reports a PostgreSQL-backed memory adapter and separate readback process. Its coverage and revision come from direct database access, not native Memory Lab API fields.
- AIGov did not run Core or a live Memory Lab service. OpenCB reports synthetic unsigned approvals and a PostgreSQL setup with pgcrypto creation skipped. Neither establishes production cross-system atomicity or Core wire compatibility.
- OpenCB extra checks X1–X5 and safeguard mutations are outside the frozen comparison. They were not reproduced by AIGov. No independent concurrency or semantic-classification benchmark was run here.

## Provenance and verification

Both archive hashes were checked before opening the OpenCB results. The OpenCB prediction file at its stated commit hashes to `bb115d72120822eb444090287faeb59075fffb2d9121725733f1936c71b92cc1` and that commit is an ancestor of the implementation commit. The original AIGov ZIP remains unchanged. This comparison is a separate post-freeze report.
