# Legacy Ed25519 execution-authorization signer: retirement record

Status: retired in Core (this commit). Startup refuses every retired signing variable
(`execution_authorization::refuse_retired_signing_configuration`, called first in `build_app_state`), so no configuration can
re-enable the signer. Consequential operations are authorized only by a hybrid authorization (`/v1/authorizations`), as the
approval-authority contract requires. The legacy `consequential_tool_call` path is refused (`LEGACY_AUTHORIZATION_RETIRED`).

## What was removed

- The Ed25519 signer: `AuthorizationPayload`, `SignedAuthorization`, `sign`, `signed_message`, `verify_signature`, and the
  `aigov.execution_authorization.v1` schema and domain constants.
- The issuance modes: `Mode` (seed and registry), `IssuerConfig`, `RegistryIssuer`, `IssuerSettings`, `mode_from_settings`,
  `init_from_env`, `enabled`, `issuer`, `prepare`, `Prepared`, `CallBinding`, `sign_prepared`, `IssuancePlan`, `plan_issuance`,
  `sign_planned_at`, `registry_key_record`, and their helpers.
- In `aigov_api.rs`: the startup check that required principals for the retired issuance, and the legacy status block that looked up a
  registry key for an authorization's issuing key. That lookup returned no key in every configuration, because the registry could not be
  configured (startup refused it), so the block could not change any status. The status route itself stays: the SDK's executor status check
  (`GET /execution-authorizations/{run}/{id}/status`) reads the stored authorization's state.

## What remains

- `approval_refusal` and `approval_refusal_base`: the gate that checks the approval evidence of a consequential call (used by
  `approval_evidence` and the policy store).
- `RETIRED_SIGNING_ENV`, `retired_signing_variables_set`, `refuse_retired_signing_configuration`, with their tests.
- `key_registry.rs`: the retired registry's verifier and its fixtures stay, because archived artifacts reference the registry and its
  verification is historical evidence. Core issues nothing with it.

## Tests removed with the retired code (27)

The regression coverage of the removed signer is removed with it. The list is kept here so that the removal is auditable.

| Group | Count | Reason |
|---|---|---|
| `execution_authorization::registry_issuance_tests::*` | 20 | They pinned the seed and registry issuance modes, which startup now refuses. Their behaviour no longer exists |
| `execution_authorization::tests::*` (signature, digest, purpose, schema, domain) | 7 | They pinned the Ed25519 signer and its verifier, which no longer exist |

Names (from the test log comparison, 901 before, 878 after, 4 added):

- `execution_authorization::registry_issuance_tests::a_hex_seed_file_is_refused_because_the_operator_format_is_base64`
- `execution_authorization::registry_issuance_tests::a_missing_anchor_refuses_every_decision`
- `execution_authorization::registry_issuance_tests::a_registry_without_a_seeds_directory_is_refused`
- `execution_authorization::registry_issuance_tests::a_registry_without_a_trust_file_is_refused`
- `execution_authorization::registry_issuance_tests::a_rolled_back_log_is_refused_while_the_anchor_remembers_the_later_state`
- `execution_authorization::registry_issuance_tests::a_seed_readable_by_other_users_is_refused`
- `execution_authorization::registry_issuance_tests::a_seed_that_does_not_match_the_registry_key_is_refused`
- `execution_authorization::registry_issuance_tests::a_seed_written_by_the_python_operator_tool_signs_under_its_registry_key`
- `execution_authorization::registry_issuance_tests::a_substituted_log_with_a_different_head_is_refused`
- `execution_authorization::registry_issuance_tests::a_trust_file_readable_by_others_is_refused_at_startup`
- `execution_authorization::registry_issuance_tests::an_active_key_without_its_seed_file_refuses_the_signature`
- `execution_authorization::registry_issuance_tests::an_event_appended_but_not_anchored_is_refused_until_reconciled`
- `execution_authorization::registry_issuance_tests::revocation_between_prepare_and_sign_refuses_the_signature`
- `execution_authorization::registry_issuance_tests::rotation_between_prepare_and_sign_refuses_the_retired_key_and_the_successor_signs`
- `execution_authorization::registry_issuance_tests::seed_settings_with_an_invalid_key_id_are_refused_and_valid_ones_select_env_mode`
- `execution_authorization::registry_issuance_tests::settings_with_both_a_seed_and_a_registry_are_refused`
- `execution_authorization::registry_issuance_tests::settings_with_neither_seed_nor_registry_disable_issuance`
- `execution_authorization::registry_issuance_tests::the_active_key_signs_and_its_signature_verifies_under_the_registry_key`
- `execution_authorization::registry_issuance_tests::with_issuance_disabled_nothing_is_reserved_or_signed`
- `execution_authorization::registry_issuance_tests::with_no_active_key_core_refuses_before_anything_is_appended`
- `execution_authorization::tests::modified_argument_digest_is_refused`
- `execution_authorization::tests::modified_payload_is_refused`
- `execution_authorization::tests::signature_for_another_purpose_is_refused`
- `execution_authorization::tests::signature_from_another_key_is_refused`
- `execution_authorization::tests::signed_authorization_verifies`
- `execution_authorization::tests::signed_message_starts_with_the_domain_prefix`
- `execution_authorization::tests::wrong_schema_is_refused`

## Historical evidence

Archived authorizations signed with the legacy Ed25519 key remain in `issued_authorizations` unchanged. Core's offline verifiers do not
verify them, because the Core code that verified them is removed. The limit is recorded here: an operator who needs to verify such an
archive must use the verifier release that issued it, against the registry snapshot in that archive. This is not a claim that the legacy
authorizations are valid now. They authorize nothing, and Core refuses any configuration that would issue them.
