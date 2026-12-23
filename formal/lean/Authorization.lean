import Std

/-! A small executable abstraction of effect authorization, not a refinement
    proof of AIGov Core's Rust or PostgreSQL implementation. -/
namespace AIGov

structure Request where
  current : Bool
  bindingMatches : Bool
  tenantMatches : Bool
  unused : Bool
  deriving Repr

def eligible (r : Request) : Bool :=
  r.current && r.bindingMatches && r.tenantMatches && r.unused

/-- A registered, completely mediated operation can emit an effect only when
    the current authorization is eligible and the performer actually changes state. -/
def gatedEffect (r : Request) (performerChangesState : Bool) : Bool :=
  eligible r && performerChangesState

/-- Monitoring observes a proposal but does not control its effect. -/
def monitoredEffect (_monitorAllows : Bool) (performerChangesState : Bool) : Bool :=
  performerChangesState

theorem gatedEffect_sound (r : Request) (changes : Bool)
    (h : gatedEffect r changes = true) : eligible r = true := by
  cases hE : eligible r <;> simp [gatedEffect, hE] at h ⊢

theorem eligibility_requires_all (r : Request)
    (h : eligible r = true) :
    r.current = true ∧ r.bindingMatches = true ∧
    r.tenantMatches = true ∧ r.unused = true := by
  simpa [eligible, Bool.and_eq_true, and_assoc] using h

theorem no_effect_when_revoked (r : Request) (changes : Bool)
    (revoked : r.current = false) : gatedEffect r changes = false := by
  simp [gatedEffect, eligible, revoked]

theorem no_effect_if_binding_differs (r : Request) (changes : Bool)
    (mismatch : r.bindingMatches = false) : gatedEffect r changes = false := by
  simp [gatedEffect, eligible, mismatch]

theorem no_effect_if_tenant_differs (r : Request) (changes : Bool)
    (mismatch : r.tenantMatches = false) : gatedEffect r changes = false := by
  simp [gatedEffect, eligible, mismatch]

theorem approved_noop (r : Request) : gatedEffect r false = false := by
  simp [gatedEffect]

/-- Abstract atomic consumption: successful authorization consumes the
    approval even when the performer produces no state change. -/
def consume (r : Request) : Request :=
  if eligible r then { r with unused := false } else r

theorem no_second_authorization (r : Request) (h : eligible r = true) :
    eligible (consume r) = false := by
  have hc : consume r = { r with unused := false } := by
    simp [consume, h]
  rw [hc]
  simp [eligible]

/-- Complete mediation is an explicit assumption relating observed effects
    to the model gate. An unregistered path is outside this assumption. -/
theorem observed_effect_sound (r : Request) (changes observed : Bool)
    (mediated : observed = true → gatedEffect r changes = true)
    (h : observed = true) : eligible r = true :=
  gatedEffect_sound r changes (mediated h)

def approved : Request := ⟨true, true, true, true⟩
def revoked : Request := ⟨false, true, true, true⟩

-- Executable positive and negative controls.
example : gatedEffect approved true = true := by decide
example : gatedEffect revoked true = false := by decide
example : gatedEffect approved false = false := by decide
example : monitoredEffect false true = true := by decide
example : gatedEffect approved true = true ∧ eligible revoked = false := by decide
example : gatedEffect (consume approved) true = false := by decide
-- The preceding stale-snapshot example distinguishes checked state from
-- current state after revocation; it is NOT a theorem of atomic writes.

#print axioms gatedEffect_sound
#print axioms eligibility_requires_all
#print axioms no_second_authorization
#print axioms observed_effect_sound

end AIGov
