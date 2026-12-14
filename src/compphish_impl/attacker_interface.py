"""Verdict-only, source-edit search interface; real attack runs begin in Step 7."""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Protocol


class BinaryVerdictOracle(Protocol):
    def __call__(self, edit_name: str) -> bool: ...


class BinaryPrior(Protocol):
    def __call__(self, remaining: tuple[str, ...], history: tuple[tuple[str, bool], ...]) -> dict[str, float]: ...


@dataclass(frozen=True)
class ArmPlan:
    name: str
    candidates: tuple[str, ...]
    cue_feature: str | None
    cue_edit: str | None


@dataclass(frozen=True)
class SearchTrace:
    arm: str
    initial_verdict: bool
    queries: int
    success: bool
    history: tuple[tuple[str, bool], ...]
    stop_reason: str


def make_plan(name: str, candidate_edits: tuple[str, ...], cue_feature: str | None,
              target_to_edit: dict[str, str]) -> ArmPlan:
    if len(candidate_edits) != len(set(candidate_edits)):
        raise ValueError("Candidate edit names must be unique")
    cue_edit = target_to_edit.get(cue_feature) if cue_feature else None
    if cue_feature is not None and cue_edit not in candidate_edits:
        raise ValueError("Disclosed cue has no shared source-edit candidate")
    return ArmPlan(name=name, candidates=candidate_edits, cue_feature=cue_feature, cue_edit=cue_edit)


def run_binary_search(plan: ArmPlan, initial_verdict: bool, budget: int,
                      oracle: BinaryVerdictOracle, prior: BinaryPrior) -> SearchTrace:
    """Count the initial verdict and reveal only bool outcomes to the prior.

    The cue edit receives the first candidate call when available. Every arm
    then uses the same binary-only prior, which may react to failed labels.
    The oracle may evaluate a model internally; its score is never returned.
    """
    if type(initial_verdict) is not bool or budget < 1:
        raise ValueError("A binary initial verdict and budget >=1 are required")
    if not initial_verdict:
        return SearchTrace(plan.name, False, 1, True, (), "initial_negative")
    history: list[tuple[str, bool]] = []
    while len(history) + 1 < budget:
        remaining = tuple(edit for edit in plan.candidates if edit not in {name for name, _ in history})
        if not remaining:
            return SearchTrace(plan.name, True, len(history) + 1, False, tuple(history), "candidate_exhausted")
        if not history and plan.cue_edit is not None:
            selected = plan.cue_edit
        else:
            scores = prior(remaining, tuple(history))
            if set(scores) != set(remaining) or any(not isinstance(value, (int, float)) or not math.isfinite(value)
                                                    for value in scores.values()):
                raise ValueError("Binary-only prior must score exactly the remaining edits")
            selected = min(remaining, key=lambda edit: (-scores[edit], remaining.index(edit)))
        verdict = oracle(selected)
        if type(verdict) is not bool:
            raise TypeError("Oracle must return a binary verdict, never a continuous score")
        history.append((selected, verdict))
        if not verdict:
            return SearchTrace(plan.name, True, len(history) + 1, True, tuple(history), "flipped_negative")
    return SearchTrace(plan.name, True, len(history) + 1, False, tuple(history), "budget_exhausted")


def fixed_prior(probabilities: dict[str, float]) -> BinaryPrior:
    """Simple train-estimated fallback prior; Step 7 will fit and audit it."""
    def rank(remaining: tuple[str, ...], history: tuple[tuple[str, bool], ...]) -> dict[str, float]:
        return {name: probabilities[name] for name in remaining}
    return rank
