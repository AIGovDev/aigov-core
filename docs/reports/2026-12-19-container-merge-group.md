# Audit report: container merge queue trigger

## Scope
PR #660 adds the `merge_group: checks_requested` trigger to `.github/workflows/container-runtime.yml`. No runtime implementation, branch protection, required check or permission changes are included.

## Risk and mitigation
Without this trigger, the container gate cannot report on merge-group commits. If required by the ruleset, this can prevent queue completion. The existing scope detector runs full container validation for non-pull-request events, preserving fail-closed behavior. Ruleset membership remains unverified.

## Verification
Static inspection confirms the trigger and existing non-PR scope behavior. The initial CI run 50524169659 failed because this report was missing; downstream compliance failures followed the report gate. Full CI and merge-group execution on the revised commit remain pending. No test success or merge completion is asserted.

## Acceptance criteria
Required checks pass on the revised commit, and the container gate reports on a merge-group commit without bypassing branch protection or enabling auto-merge.

## Evaluation gate
Status: pending. Required CI and merge-group container validation must pass before integration. Static inspection alone is insufficient.

## Human approval gate
Status: pending. No human approval is asserted. Existing review and branch protection requirements remain unchanged.
