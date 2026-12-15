# LessWrong authorization comparison — scoped research script

## Scope

This change adds a research-only Python runner under `scripts/`, without modifying runtime authorization, production policy, or executor behavior. The comparator arms are deliberately synthetic educational baselines, not independent vendor systems. `scripts/authorization_comparison_live.py` is not a validated safety benchmark; its numerical outputs must not be presented as efficacy evidence until the research protocol and code are independently reviewed.

## Evaluation gate

The live executor lifecycle suite previously completed 53/53 checks using a Docker Core integration, with local side-effect logging. This is prior evidence for the underlying integration rather than a passing test result for this new research script. The comparison runner has **not** been run or independently validated in this PR. It defaults to two repetitions per scenario and four arms; full-scale runs and statistical analysis are not claimed. A PR merge should not be interpreted as validation of experimental conclusions.

## Human approval gate

The Core's real authorizations remain contingent on policy and human approvals, with the original approval event bound to the tool and arguments. The research script cannot change the underlying policy or authorization gate. Its synthetic baseline arms use in-process Boolean decisions and must not be described as real human-approval systems.

## Limitations

The side effect is a local append-only log, standing in for an external system. Trial latency across synthetic in-process comparators and an HTTP-backed signed executor includes different transport costs and is therefore descriptive only, not a controlled comparison of cryptographic overhead. No assurance about the safety of unconstrained AI agents follows from these trials.
