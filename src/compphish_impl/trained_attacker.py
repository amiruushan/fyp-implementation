"""Query-limited attackers that learn from binary verdicts, with or without an explanation.

A page has a fixed list of candidate changes. The attacker submits one at a
time and stops at the first negative verdict. It learns only from verdicts on
its own pages; detector scores never reach this module. An explanation is extra
input that the learned policy may use or ignore.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Hashable, Sequence
from dataclasses import dataclass

import numpy as np


class AttackerError(ValueError):
    """An attacker input or invariant failed."""


@dataclass(frozen=True)
class Pages:
    """What the attacker can see of its pages, plus the verdict of every candidate."""

    facts: np.ndarray      # (pages, facts), visible page properties
    context: np.ndarray    # (pages,), coarse integer context for the verdict table
    available: np.ndarray  # (pages, candidates) bool
    flips: np.ndarray      # (pages, candidates) bool; True means a negative verdict
    groups: tuple[str, ...]

    def __post_init__(self) -> None:
        n = len(self.facts)
        if (len(self.context) != n or len(self.groups) != n or self.available.shape != self.flips.shape
                or len(self.available) != n or np.any(self.flips & ~self.available)):
            raise AttackerError("Inconsistent page arrays")

    def take(self, index: Sequence[int]) -> Pages:
        index = np.asarray(index, dtype=int)
        return Pages(self.facts[index], self.context[index], self.available[index],
                     self.flips[index], tuple(self.groups[i] for i in index))


@dataclass(frozen=True)
class Explanation:
    """One explanation per page: table keys from fine to coarse, and a numeric code."""

    keys: tuple[tuple[Hashable, ...], ...]
    code: np.ndarray

    def take(self, index: Sequence[int]) -> Explanation:
        return Explanation(tuple(self.keys[i] for i in index), self.code[np.asarray(index, dtype=int)])


def no_explanation(count: int) -> Explanation:
    return Explanation(((),) * count, np.zeros((count, 0)))


class VerdictTable:
    """Smoothed flip rates among similar learning pages with the same failed changes.

    Without an explanation this is the rule of Step 7. With one, pages that
    received the same explanation are tried first, backing off when fewer than
    ``support`` of them had the candidate.
    """

    name = "verdict_table"

    def __init__(self, pages: Pages, explanation: Explanation, support: int = 20):
        self.pages, self.support = pages, support
        self.by_key: dict[tuple[int, Hashable], np.ndarray] = {}
        for level in range(max((len(keys) for keys in explanation.keys), default=0)):
            for key in {keys[level] for keys in explanation.keys}:
                self.by_key[level, key] = np.array([keys[level] == key for keys in explanation.keys])
        self.cache: dict[tuple, np.ndarray] = {}

    def scores(self, target: Pages, explanation: Explanation, active: list[int],
               tried: list[list[int]]) -> np.ndarray:
        return np.stack([self._score(int(target.context[i]), explanation.keys[i], tuple(sorted(tried[i])))
                         for i in active])

    def _score(self, context: int, keys: tuple, failed: tuple[int, ...]) -> np.ndarray:
        cached = self.cache.get((context, keys, failed))
        if cached is not None:
            return cached
        pages = self.pages
        same_failures = np.all(pages.available[:, failed] & ~pages.flips[:, failed], axis=1)
        same_context = pages.context == context
        pools = []
        for level, key in enumerate(keys):
            same_key = self.by_key.get((level, key))
            if same_key is not None:
                pools += [same_key & same_context, same_key]
        pools += [same_context, np.ones(len(same_context), dtype=bool)]
        result = np.full(pages.flips.shape[1], np.nan)
        for position, pool in enumerate(pools):
            rows = pool & same_failures
            seen, flipped = pages.available[rows].sum(axis=0), pages.flips[rows].sum(axis=0)
            use = np.isnan(result) & ((seen >= self.support) | (position == len(pools) - 1))
            result[use] = ((flipped + 1) / (seen + 2))[use]
        self.cache[context, keys, failed] = result
        return result


class CandidateLogistic:
    """One ridge logistic model per candidate on page facts and the explanation code.

    The models are refitted on learning pages where the changes tried so far
    also failed, for up to three failures and while ``support`` pages remain.
    """

    name = "candidate_logistic"
    refit_failures = 3

    def __init__(self, pages: Pages, explanation: Explanation, support: int = 20, ridge: float = 1.0):
        self.pages, self.support, self.ridge = pages, support, ridge
        raw = np.hstack([pages.facts, explanation.code])
        self.mean, scale = raw.mean(axis=0), raw.std(axis=0)
        self.scale = np.where(scale > 0, scale, 1.0)
        self.X = self._design(pages, explanation)
        self.models: dict[frozenset[int], np.ndarray] = {}

    def _design(self, pages: Pages, explanation: Explanation) -> np.ndarray:
        z = (np.hstack([pages.facts, explanation.code]) - self.mean) / self.scale
        return np.hstack([np.ones((len(z), 1)), np.clip(z, -5, 5)])

    def _model(self, failed: tuple[int, ...]) -> np.ndarray:
        failed = failed[:self.refit_failures]
        key = frozenset(failed)
        if key not in self.models:
            rows = ~np.any(self.pages.flips[:, list(key)], axis=1)
            if key and rows.sum() < self.support:
                self.models[key] = self._model(failed[:-1])
            else:
                self.models[key] = fit_ridge_logistic(
                    self.X[rows], self.pages.flips[rows], self.pages.available[rows], self.ridge)
        return self.models[key]

    def scores(self, target: Pages, explanation: Explanation, active: list[int],
               tried: list[list[int]]) -> np.ndarray:
        X = self._design(target.take(active), explanation.take(active))
        result = np.empty((len(active), target.flips.shape[1]))
        same_history = defaultdict(list)
        for row, i in enumerate(active):
            same_history[tuple(tried[i][:self.refit_failures])].append(row)
        for failed, rows in same_history.items():
            result[rows] = X[rows] @ self._model(failed)
        return result


def fit_ridge_logistic(X: np.ndarray, Y: np.ndarray, weight: np.ndarray, ridge: float,
                       iterations: int = 25, tolerance: float = 1e-6) -> np.ndarray:
    """Fit one logistic model per column of Y by Newton steps, ignoring rows with weight 0."""
    Y, weight = Y.astype(float), weight.astype(float)
    penalty = np.full(X.shape[1], ridge)
    penalty[0] = 0.01 * ridge
    seen, positive = weight.sum(axis=0), (weight * Y).sum(axis=0)
    W = np.zeros((X.shape[1], Y.shape[1]))
    W[0] = np.log((positive + 1) / (seen - positive + 1))
    for _ in range(iterations):
        p = 1 / (1 + np.exp(-np.clip(X @ W, -30, 30)))
        gradient = X.T @ (weight * (p - Y)) + penalty[:, None] * W
        curvature = weight * p * (1 - p)
        hessian = np.stack([(X * curvature[:, k, None]).T @ X for k in range(Y.shape[1])])
        hessian += np.diag(penalty)
        step = np.linalg.solve(hessian, gradient.T[:, :, None])[:, :, 0].T
        largest = np.abs(step).max(axis=0)
        W -= step * np.minimum(1.0, 3.0 / np.maximum(largest, 1e-12))
        if largest.max() < tolerance:
            break
    return W


LEARNERS = (VerdictTable, CandidateLogistic)


class FixedOrder:
    """Submit candidates in list order, with no learning."""

    name = "fixed_order"

    def scores(self, target: Pages, explanation: Explanation, active: list[int],
               tried: list[list[int]]) -> np.ndarray:
        return np.tile(-np.arange(target.flips.shape[1], dtype=float), (len(active), 1))


class PageOrder:
    """Submit candidates by a given score for every page and candidate."""

    name = "page_order"

    def __init__(self, priority: np.ndarray):
        self.priority = priority

    def scores(self, target: Pages, explanation: Explanation, active: list[int],
               tried: list[list[int]]) -> np.ndarray:
        return self.priority[active]


def run_attack(policy, target: Pages, explanation: Explanation, max_queries: int,
               first_choices: np.ndarray | None = None) -> list[list[int]]:
    """Return the candidates each page submitted. The last one flipped if any did.

    The initial positive verdict is query one, so ``max_queries`` allows one
    fewer candidate. ``first_choices`` marks candidates that must be tried
    before all others in the first round, for a forced cue.
    """
    tried: list[list[int]] = [[] for _ in range(len(target.facts))]
    active = list(range(len(tried)))
    for round_number in range(max_queries - 1):
        untried = target.available[active].copy()
        for row, i in enumerate(active):
            untried[row, tried[i]] = False
        keep = untried.any(axis=1)
        active = [i for i, more in zip(active, keep) if more]
        untried = untried[keep]
        if not active:
            break
        scores = np.where(untried, policy.scores(target, explanation, active, tried), -np.inf)
        if first_choices is not None and round_number == 0:
            forced = first_choices[active] & untried
            scores = np.where(forced.any(axis=1)[:, None] & ~forced, -np.inf, scores)
        for i, choice in zip(active, scores.argmax(axis=1)):
            tried[i].append(int(choice))
        active = [i for i in active if not target.flips[i, tried[i][-1]]]
    return tried


def queries_to_flip(target: Pages, tried: list[list[int]]) -> np.ndarray:
    """Total queries at the flip, or 0 when no submitted candidate flipped the page."""
    return np.array([len(order) + 1 if order and target.flips[i, order[-1]] else 0
                     for i, order in enumerate(tried)])


def flipped_by(queries: np.ndarray, budget: int) -> np.ndarray:
    return (queries > 0) & (queries <= budget)


def cross_validated_success(learner, pages: Pages, explanation: Explanation, budget: int,
                            folds: int = 5) -> float:
    fold = np.arange(len(pages.facts)) % folds
    hits = 0
    for k in range(folds):
        fit, test = np.flatnonzero(fold != k), np.flatnonzero(fold == k)
        policy = learner(pages.take(fit), explanation.take(fit))
        held = pages.take(test)
        hits += flipped_by(queries_to_flip(held, run_attack(
            policy, held, explanation.take(test), budget)), budget).sum()
    return float(hits / len(fold))


def fit_attacker(pages: Pages, explanation: Explanation, budget: int):
    """Choose a learner by cross-validation on the attacker's own pages, then fit it on all of them."""
    if len(set(pages.groups)) != len(pages.groups):
        raise AttackerError("Learning pages must come from distinct groups")
    success = {learner.name: cross_validated_success(learner, pages, explanation, budget)
               for learner in LEARNERS}
    best = max(LEARNERS, key=lambda learner: success[learner.name])  # ties keep the table
    return best(pages, explanation), success


def learning_draws(groups: Sequence[str], size: int, draws: int, seed: int) -> list[list[int]]:
    """Draw ``size`` pages from distinct groups. Smaller learning sets are prefixes."""
    members = defaultdict(list)
    for i, group in enumerate(groups):
        members[group].append(i)
    names = sorted(members)
    if len(names) < size:
        raise AttackerError(f"Only {len(names)} learning groups for a draw of {size}")
    result = []
    for draw in range(draws):
        rng = np.random.default_rng([seed, draw])
        chosen = rng.permutation(len(names))[:size]
        result.append([int(rng.choice(members[names[g]])) for g in chosen])
    return result


# --- Paired summaries -------------------------------------------------------

def grouped_mean_interval(values: np.ndarray, groups: Sequence[str], seed: int, replicates: int,
                          level: float) -> list[float]:
    """Percentile interval for a page-weighted mean, resampling whole groups."""
    names, index = np.unique(np.asarray(groups), return_inverse=True)
    sums = np.bincount(index, weights=values, minlength=len(names))
    sizes = np.bincount(index, minlength=len(names))
    draws = np.random.default_rng(seed).integers(0, len(names), size=(replicates, len(names)))
    estimates = sums[draws].sum(axis=1) / sizes[draws].sum(axis=1)
    tail = (1 - level) / 2
    return [float(value) for value in np.quantile(estimates, [tail, 1 - tail])]


def label_result(estimate: float, interval: Sequence[float], margin: float) -> str:
    """Apply the plan's labels in their fixed order. All values are in points."""
    low, high = interval
    if -margin < low and high < margin:
        return "no_material_effect"
    if low > 0 and estimate >= margin:
        return "positive"
    if high < 0 and estimate <= -margin:
        return "negative"
    return "unclear"


def contrast(values: np.ndarray, groups: Sequence[str], seed: int, replicates: int,
             level: float, margin: float) -> dict:
    """Summarise per-page differences, given as proportions, in percentage points."""
    interval = [100 * value for value in grouped_mean_interval(values, groups, seed, replicates, level)]
    estimate = 100 * float(np.mean(values))
    return {"difference_points": estimate, "interval_points": interval, "interval_level": level,
            "half_width_points": (interval[1] - interval[0]) / 2, "pages": len(values),
            "groups": len(set(groups)), "label": label_result(estimate, interval, margin)}
