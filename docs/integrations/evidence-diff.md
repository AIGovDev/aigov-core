# Compare two signed audit exports offline

Set `AIGOV_POLICY_TRUST_ED25519_JSON` to public verification keys independently
obtained for the expected signer. Use the same reviewed configuration for both
inputs. Do not copy trust material out of an export.

```sh
aigov evidence diff before.json after.json
```

The command prints a JSON object containing **only changed** `run_id`,
`policy_version`, and `decision_verdict` values, with `before` and `after`
members. Two verified inputs with the same fields yield `{}`. This is not a
chronological comparison; operand order is caller-supplied. A result can
contain a historical `BLOCKED` decision with exit 0 because the command
verifies the record, not whether the release should proceed. Failure to
verify either input produces a nonzero exit and no diff on stdout.

The command accepts only document-bound signature versions v2/v3 and uses
Core's live verification rules, including trust, expiry and key lifecycle.
It does not prove a real-world effect, certify compliance, or verify authority
to take any new action. It reads both whole files rather than attempting proof
of isolated field membership.

## Try it with disposable fixtures

From the checkout root, after installing this revision of the Core Python CLI:

```sh
demo=examples/evidence-interoperability/fixtures
AIGOV_POLICY_TRUST_ED25519_JSON="$(cat "$demo/trust-both.json")" \
  aigov evidence diff "$demo/export-1.json" "$demo/export-2.json"
```

The fixture run IDs are `synthetic-release-1` and `synthetic-release-2`.
Never configure the fixture public keys in a real environment.
