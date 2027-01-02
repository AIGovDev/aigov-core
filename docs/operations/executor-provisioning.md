# Executor provisioning: tenant-scoped execution principals

A consequential operation (a model promotion, or a consequential tool call) is performed by the **executor** role, under a hybrid
authorization that Core issued and a human approval that Core verified. The executor is a dedicated, tenant-scoped principal with
its own credential. There is no shared, global executor credential, and no production identity, secret or tenant identifier is
written in code or in documentation.

The values below are placeholders. Real credentials are generated and held by the operator, never committed.

## 1. Core: the principal table (`AIGOV_PRINCIPALS_JSON`)

Core maps each transport credential to exactly one principal, role and tenant. The roles are `agent`, `approver` and `executor`
(`rust/src/principals.rs`). An executor credential is valid for one tenant only:

```json
{
  "<agent-credential>":    {"principal": "agent:<tenant-id>",    "identity": "agent:<tenant-id>",    "role": "agent",    "tenant": "<tenant-id>"},
  "<approver-credential>": {"principal": "approver:<tenant-id>", "identity": "approver:<tenant-id>", "role": "approver", "tenant": "<tenant-id>"},
  "<executor-credential>": {"principal": "executor:<tenant-id>", "identity": "executor:<tenant-id>", "role": "executor", "tenant": "<tenant-id>"}
}
```

Rules enforced by Core:

- Only the executor role may post `model_promoted` and `consequential_tool_call`. An agent that posts either is refused with
  `ROLE_NOT_PERMITTED`. An executor may not record an approval or a revocation.
- The executor's `identity` is the audience of its hybrid authorizations. The Compliance Engine passes it as `executor_audience`, and
  Core refuses an authorization whose audience does not match the authenticated identity.
- A credential that is missing from the table, or mapped to another tenant, cannot act for the tenant.

## 2. Compliance Engine: per-tenant Core credentials (`AIGOV_CORE_TENANT_KEYS_JSON`)

The Compliance Engine holds one credential per tenant and role. The value for a tenant is an object with a credential per role:

```json
{
  "<tenant-id>": {
    "agent":    "<agent-credential>",
    "approver": "<approver-credential>",
    "executor": "<executor-credential>"
  }
}
```

Each role must be present for the operation that needs it:

- Evidence submission for `model_promoted` and `consequential_tool_call` uses the **executor** credential. It never falls back to the
  agent credential.
- Human approvals use the **approver** credential.
- All other evidence uses the **agent** credential.

Fail-closed behaviour (verified by `rust/tests/core_promotion_gate_http.rs`):

- A tenant with no executor credential is refused with `CORE_UNAVAILABLE` ("no Core credential is configured for this tenant"),
  and nothing is recorded in Core.
- A tenant given as a bare string receives only the agent role. Its promotions are refused in the same way, so the bare form
  cannot promote.
- An unknown role name, or a credential that is not a string, makes the configuration invalid at startup
  (`configure_from_env` returns an error).

## 3. Checklist for a new tenant

1. Generate three distinct credentials (agent, approver, executor). Store them in the operator's secret store, not in this repository.
2. Add three entries for the tenant to `AIGOV_PRINCIPALS_JSON` on the Core process, with `role` set to `agent`, `approver` and
   `executor` respectively, and `tenant` set to the tenant's identifier.
3. Add the tenant to `AIGOV_CORE_TENANT_KEYS_JSON` on the Compliance Engine process, with the three credentials under the role names.
4. Configure Core's authorization keys and the identity gateway trust for the tenant (the HTTP contract is in the approval-authority contract document on PR #740).
5. Verify: a promotion through the Compliance Engine succeeds with the executor path; a request with the agent credential alone is
   refused for the promotion (`ROLE_NOT_PERMITTED` or `CORE_UNAVAILABLE`).

## 4. Tests that pin this

- `rust/src/principals.rs` unit tests (`executor_role_tests`): the executor-only rule and the tenant scoping of roles.
- `rust/tests/approval_before_authorization.rs`: an executor is the principal that may post a consequential operation; a legacy
  consequential call is refused and writes nothing.
- Compliance Engine `rust/tests/core_promotion_gate_http.rs`: a tenant without an executor credential is refused, and the refusal
  writes nothing in Core.
- Compliance Engine `rust/tests/approval_lifecycle_http.rs` and `rust/tests/hybrid_promotion_e2e_pg.rs`: the full hybrid path, with a
  dedicated tenant executor credential, against a real Core process.

## Open items

- The test fixtures generate per-tenant credentials named `executor-<tenant>` and identities named `executor:<tenant>`. They are test
  material only, and are never used outside the test harness.
- Rotation and revocation of executor credentials are an operator procedure. Core does not yet publish a rotation endpoint; a
  credential is changed by updating `AIGOV_PRINCIPALS_JSON` and restarting Core.
