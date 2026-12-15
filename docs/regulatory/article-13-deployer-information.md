# Article 13 (transparency and provision of information to deployers): what the repository supports

Status: **human assessment required**. This document does not certify compliance with Article 13 and does not claim that any
AIGov component determines it. The mapping in `conformity/ai-act-control-mapping.json` links the obligation to this document as
its human assessment.

## What the obligation requires (summary, to be checked against the Official Journal text before citation)

High-risk AI systems must be designed so that deployers can interpret their output and use it appropriately. The provider must
supply instructions for use that describe, among other things, the provider's identity, the system's intended purpose and
characteristics, its level of accuracy and robustness, known limitations, the human oversight measures, and how to collect and
interpret the logs.

## What the software provides (implemented, tested)

- An append-only, hash-chained evidence ledger with a verification route (`GET /verify`, `rust/src/audit_store.rs` `verify_chain`).
- Exports of a run's records (`GET /api/export/{run_id}`) and bundle hashes (`GET /bundle-hash`), so a deployer can check what
  was recorded. Tests: `rust/tests/export_signature_binding.rs`, `rust/tests/oidc_gate_http.rs` (section 7).
- These support the deployer's interpretation of logs. They are not instructions for use.

## What a human must provide and assess

For each high-risk system, a person accountable for the provider must write and approve:

1. The provider's identity and contact details.
2. The system's intended purpose, the persons and conditions for which it is intended, and the conditions it is not intended for.
3. Accuracy, robustness and cybersecurity characteristics, with the metrics and the test conditions that produced them.
4. Known or foreseeable risks and limitations, including misuse that the provider can foresee.
5. The human oversight measures, and how a deployer should use the outputs.
6. How the deployer collects, stores and interprets the logs this repository produces.

None of these items exists in this repository for any system. Their presence is not verified by any test here.

## Limits

- No automated check confirms that instructions for use are complete or correct.
- The repository's own statement applies: AIGov is not a certification and does not determine legal compliance.
