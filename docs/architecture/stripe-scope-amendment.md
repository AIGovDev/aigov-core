# Closure scope amendment: Stripe test-mode billing tests

Owner decision (approved, option 2): the four `stripe_real_test_mode` tests may be excluded from the mandatory architectural separation
closure gate, subject to verification that they do not exercise the separation's security-critical requirements. This record is that
verification and the formal amendment. It is not a passing result and it is not a general waiver of billing validation.

Status: **NOT RUN — OUTSIDE SEPARATION CLOSURE SCOPE.** The tests need `STRIPE_TEST_SECRET_KEY`. No credential was requested, retrieved or
exposed. The tests are preserved unchanged (`rust/tests/stripe_real_test_mode.rs` in the engine repository, commit `ac789d29` and
earlier; their assertions were not edited).

## The four tests

| Test | What it exercises | Separation requirement touched? |
|---|---|---|
| `stripe_semantics_the_design_relies_on` | Stripe API behaviour the billing design assumes (metadata, price objects, idempotency) | No |
| `this_code_against_real_stripe_through_the_fault_proxy` | Usage reporting and reconciliation of billing usage with Stripe, through a fault proxy | No (billing metering, not evidence integrity) |
| `contract_priced_subscriptions_against_real_stripe` | Subscriptions and priced contracts; includes the checkout price check (a price must be stamped with the caller's tenant) | Tenant isolation of billing prices only, not of approvals or authorization |
| `contract_lifecycle_with_test_clock_against_real_stripe` | Billing lifecycle with a test clock | No |

## Verification that none exercises a mandatory separation requirement

The mandatory separation requirements (the security matrix rows 1 to 19, and the contract's invariants) are: identity assertions,
the approval lifecycle, single-use consumption, revocation, generic evidence never approving, the executor's role, the legacy bypass,
fail-closed behaviour, the trust boundary and its anchor, and evidence integrity. None of the four tests asserts any of them:

- No test records, verifies or consumes an approval, an authorization or a revocation.
- No test reads or changes the trust file, the trust manifest or the trust anchor.
- No test asserts ledger evidence, record hashes or chain integrity. Usage reports are billing records, not ledger evidence.
- The one cross-tenant assertion (checkout price owned by another tenant is refused) is a billing rule. Its tenant-stamp rule is also
  executed without Stripe, in the engine's `rust/tests/billing_contract_pricing.rs`,
  `checkout_may_use_only_active_licensed_prices_stamped_with_the_callers_tenant` (default suite, passing). The four tests add only the
  live Stripe response for that rule.

Conclusion: the four tests validate billing integration with Stripe. They do not validate separation requirements, and the separation's
coverage for the price rule is executed without Stripe.

## Amendment

1. The four tests are excluded from the mandatory architectural separation closure gate: `NOT RUN — OUTSIDE SEPARATION CLOSURE SCOPE`.
2. Their assertions are preserved. They remain the validation for Stripe behaviour.
3. **Production billing release requires a successful run of these four tests** against Stripe test mode. This amendment does not change
   that requirement, and billing is not released to production without it.
