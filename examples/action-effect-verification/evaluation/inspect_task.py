"""Inspect AI harness for deterministic fixture replay, not an LLM benchmark."""
from inspect_ai import Task, task
from inspect_ai.dataset import Sample
from inspect_ai.scorer import CORRECT, INCORRECT, Score, accuracy, scorer
from inspect_ai.solver import solver

from refund_demo import SPECS, replay

@solver
def run_fixture():
    async def solve(state, generate):
        state.store.set("refund_evidence", replay(state.metadata["fixture"]))
        return state
    return solve

@scorer(metrics=[accuracy()])
def verify_outcome():
    async def score(state, target):
        evidence = state.store.get("refund_evidence")
        outcome = evidence["outcome"]
        return Score(value=CORRECT if outcome == target.text else INCORRECT,
                     answer=outcome, explanation=f"Observed outcome: {outcome}",
                     metadata=evidence)
    return score

@task
def verify_agent_effects():
    return Task(
        dataset=[Sample(id=key, input=f"Replay {key}", target=spec[2],
                        metadata={"fixture": key}) for key, spec in SPECS.items()],
        solver=run_fixture(), scorer=verify_outcome(),
    )
