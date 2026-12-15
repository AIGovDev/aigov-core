# Building independently verifiable AI decision records

> Publication status: draft for external publication. This in-repository article is reproducible with the checked-in example; it is not yet a third-party publication.

A log line that says “approved” is not enough for independent review. A reviewer needs to know which records were included, whether the chain is internally consistent, whether the signer was trusted, and what the evidence does not establish.

AIGov Core exports hash-linked evidence records and, for the smolagents reference path, signed authorizations scoped to a run, executor audience, tool, and argument digest. The offline verifier checks those bindings without contacting the Core service.

## Separate integrity from identity

Hash-chain verification detects changes relative to the supplied chain head. It does not identify who created the records. Likewise, a signature verifies against a public key, but a key copied from the same export is not an independent trust anchor.

For independent verification, distribute or pin the expected public key through a separate trusted channel. Then give the verifier the trace, audit export, expected key, and expected executor audience.

## Reproduce and verify

Run the [Core-backed smolagents scenario](../articles/enforcing-agent-workflow-policies.md#reproduce-the-scenario) to create the files. Set the expected key from a separately trusted source; the example trace includes a public key for inspection, but do not use that embedded value as the trust anchor in an independent review.

```bash
python scripts/verify_smolagents_demo.py \
  --trace /tmp/aigov-smolagents-demo/execution-trace.json \
  --audit-export /tmp/aigov-smolagents-demo/audit-export.json \
  --trusted-public-key "$AIGOV_DEMO_TRUSTED_PUBLIC_KEY" \
  --expected-audience executor:smol
```

The verifier checks authorization signatures and scopes, ledger-record binding, receipt-to-authorization correspondence, replay uniqueness, and exported-event digest. Its implementation and complete invocation are in [the verifier script](../../scripts/verify_smolagents_demo.py) and [the reproduction guide](../../examples/integrations/huggingface/README.md#reproducible-smolagents-trusted-execution-demonstration).

## Interpreting a passing result

A successful check means the supplied files are consistent with the expected key and scope under the verifier's rules. It does not establish that the key belongs to a particular organization unless the reviewer obtained it from a trusted source. It also does not establish that an external service performed the action, that a human approval process was legitimate, or that a legal requirement was satisfied.

Retain the expected key or its fingerprint separately from the evidence package. Record the verifier version and the exact files checked. For long-lived records, also retain the chain head in a separately controlled store so an attacker cannot replace both the export and its claimed head.

## Sources

- [smolagents demo and trust assumptions](../../examples/integrations/huggingface/README.md#reproducible-smolagents-trusted-execution-demonstration)
- [Offline verifier source](../../scripts/verify_smolagents_demo.py)
- [Signed export verifier guide](../signed-audit-export-verifier.md)
- [AIGov Core repository](https://github.com/AIGovDev/aigov-core)
