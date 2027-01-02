# SDK identity boundary: provisioning and trust model (Decision A)

Decision A is binding: identity-gateway private signing keys are never distributed to standalone SDKs, agents, trusted adapters, or
executor processes. SDK integrations consume identity assertions only through the trusted identity-gateway boundary. There is no local
signing fallback, and no weakening of the boundary for compatibility.

## Roles and what each may hold

| Party | Holds | Never holds |
|---|---|---|
| Identity gateway (the Compliance Engine's gateway role) | Its assertion signing seed, provisioned to the gateway process only (`AIGOV_IDENTITY_GATEWAY_SEED_FILE`, owner-only file) | Any approver or executor credential |
| Core | Its authorization keys (`AIGOV_AUTHORIZATION_SEED_FILE`), the gateway's public trust (`AIGOV_IDENTITY_GATEWAY_TRUST_FILE`), the human bindings (`AIGOV_HUMAN_BINDINGS_JSON`) | The gateway's signing seed |
| Human approver | Their own approval signing key (hybrid), used to sign an approval artifact over one request's promotion | The gateway seed; another approver's key |
| Agent, SDK, trusted adapter | A tenant-scoped agent transport credential | Any gateway seed; any executor credential; any approver key |
| Executor process | A tenant-scoped executor transport credential (`AIGOV_CORE_TENANT_KEYS_JSON` role `executor`) | The gateway seed; an approver key |

## The flow

1. The agent (through the SDK or adapter) asks the gateway boundary for an approval request. The request is recorded in the Compliance Engine.
2. The human approves through the gateway: the gateway verifies the human's session, asserts the human's identity to Core with its own
   key, and forwards the human's hybrid approval artifact. Core verifies both and records the approval. The approval is authoritative only
   when Core has recorded it through the approval lifecycle (`POST /v1/approvals`).
3. The agent requests the authorization for that approval (`POST /api/hybrid/authorizations`). Core issues it only for the bound executor
   audience.
4. The executor submits the consequential operation with the authorization and the approval. Core consumes the approval and appends the
   operation in one transaction.

No step lets an SDK sign an identity assertion. The approver's artifact is signed by the approver's own key, which is a human's key and
never the gateway's.

## What the code enforces today

- Generic evidence never establishes a human approval (Decision B). `human_approved` and `human_approval_revoked` posted to
  `POST /evidence` are refused in every mode with `APPROVAL_LIFECYCLE_REQUIRED`.
- A consequential operation that names a legacy approval (`approval_event_id`) with no hybrid authorization is refused on PostgreSQL with
  `LEGACY_AUTHORIZATION_RETIRED` (pinned by the Compliance Engine's `legacy_retired_pg` test).
- The Compliance Engine records an approval only through its own tenant's approver credential (`CORE_TENANT_MISMATCH`), and only for the
  request's own lifecycle id (`ha_req_<request id>`).

## What is not yet migrated

The standalone SDK (`python/aigov_py/trusted/*`), the smolagents adapter (`python/aigov_py/runtime/adapters/smolagents.py`), the CLI, and
the integration examples still submit the retired form. Core refuses it explicitly, so these integrations fail closed. Their migration is
to route each call through the gateway boundary above, not to hold a key. That migration is not complete; the inventory in
`docs/architecture/legacy-integration-inventory.md` lists each consumer and its status.
