"""Truthful explanations of one verdict: the paper's cue rule, exact SHAP and tabular LIME.

These functions belong to the defender and may read detector scores. Only the
named features, with a direction for SHAP and LIME, are passed to an attacker.
"""

from __future__ import annotations

from collections.abc import Callable

import numpy as np

from .trained_attacker import Explanation


class ExplanationError(ValueError):
    """An explanation could not be computed as specified."""


def linear_shap(coefficients: np.ndarray, X: np.ndarray, background: np.ndarray) -> np.ndarray:
    """Interventional Shapley values of a linear score."""
    return coefficients * (X - background.mean(axis=0))


def boosting_shap(model, X: np.ndarray, background: np.ndarray) -> np.ndarray:
    """Exact interventional Shapley values of a gradient-boosting raw score.

    For one page x, one background row b and one leaf, a feature on the path is
    satisfied by x only, by b only, by both, or by neither. With p features met
    only by x and q only by b, the leaf's value is shared in closed form.
    """
    X, background = X.astype(np.float32), background.astype(np.float32)
    result = np.zeros(X.shape)
    for (tree,) in model.estimators_:
        structure = tree.tree_
        stack = [(0, {})]
        while stack:
            node, bounds = stack.pop()
            left, right = structure.children_left[node], structure.children_right[node]
            if left != right:
                feature, threshold = int(structure.feature[node]), structure.threshold[node]
                low, high = bounds.get(feature, (-np.inf, np.inf))
                stack.append((left, {**bounds, feature: (low, min(high, threshold))}))
                stack.append((right, {**bounds, feature: (max(low, threshold), high)}))
                continue
            if not bounds:
                continue
            features = list(bounds)
            limits = np.array([bounds[feature] for feature in features])
            in_x = ((X[:, features] > limits[:, 0]) & (X[:, features] <= limits[:, 1]))[:, None, :]
            in_b = ((background[:, features] > limits[:, 0])
                    & (background[:, features] <= limits[:, 1]))[None, :, :]
            only_x, only_b = in_x & ~in_b, in_b & ~in_x
            possible = (in_x | in_b).all(axis=2)
            p, q = only_x.sum(axis=2), only_b.sum(axis=2)
            gain, loss = _SHARE[0][p, q] * possible, _SHARE[1][p, q] * possible
            value = structure.value[node, 0, 0]
            for position, feature in enumerate(features):
                result[:, feature] += value * (only_x[:, :, position] * gain
                                               - only_b[:, :, position] * loss).sum(axis=1)
    return result * model.learning_rate / len(background)


def _shares(size: int = 9) -> tuple[np.ndarray, np.ndarray]:
    factorial = np.cumprod(np.concatenate([[1.0], np.arange(1, 2 * size)]))
    gain, loss = np.zeros((size, size)), np.zeros((size, size))
    for p in range(size):
        for q in range(size):
            if p:
                gain[p, q] = factorial[p - 1] * factorial[q] / factorial[p + q]
            if q:
                loss[p, q] = factorial[p] * factorial[q - 1] / factorial[p + q]
    return gain, loss


_SHARE = _shares()


def lime_weights(score: Callable[[np.ndarray], np.ndarray], X: np.ndarray, train: np.ndarray,
                 binary: np.ndarray, samples: int, seed: int) -> np.ndarray:
    """Tabular LIME: a local ridge model on 'same quartile bin as this page' indicators.

    Neighbours draw every feature independently from its training values. The
    kernel width, 0.75 times the root of the feature count, and the ridge
    penalty of 1 are the defaults of the published LIME package. Drawing real
    training values replaces that package's draw from a fitted normal.
    """
    features = X.shape[1]
    edges = [np.array([0.5]) if binary[j] else np.unique(np.quantile(train[:, j], [0.25, 0.5, 0.75]))
             for j in range(features)]
    result = np.empty(X.shape)
    for i, x in enumerate(X):
        rng = np.random.default_rng([seed, i])
        neighbours = train[rng.integers(0, len(train), size=(samples, features)), np.arange(features)]
        neighbours[0] = x
        same = np.column_stack([np.searchsorted(edges[j], neighbours[:, j]) == np.searchsorted(edges[j], x[j])
                                for j in range(features)]).astype(float)
        distance = (1 - same).sum(axis=1)
        weight = np.sqrt(np.exp(-distance / (0.75 ** 2 * features)))
        y = score(neighbours)
        centre, level = np.average(same, axis=0, weights=weight), np.average(y, weights=weight)
        Z = same - centre
        result[i] = np.linalg.solve((Z * weight[:, None]).T @ Z + np.eye(features),
                                    Z.T @ (weight * (y - level)))
    return result


def ranked_cues(reductions: np.ndarray, eligible: np.ndarray, count: int,
                minimum: float) -> list[tuple[int, ...]]:
    """Eligible features by falling score reduction, ties by feature order."""
    result = []
    for values, allowed in zip(reductions, eligible):
        order = [int(j) for j in np.argsort(-values, kind="stable") if allowed[j] and values[j] > minimum]
        result.append(tuple(order[:count]))
    return result


def signed_top(values: np.ndarray, count: int) -> list[tuple[tuple[int, int], ...]]:
    """The largest attributions by size, each with the sign of its push towards phishing."""
    result = []
    for row in values:
        order = [int(j) for j in np.argsort(-np.abs(row), kind="stable") if row[j] != 0][:count]
        result.append(tuple((j, 1 if row[j] > 0 else -1) for j in order))
    return result


def as_explanation(named: list[tuple], features: int) -> Explanation:
    """Encode ranked feature lists. Items are a feature, or a (feature, sign) pair.

    The table keys are the full ranked list, then its first item. The numeric
    code gives the first of k items weight 1, the second (k-1)/k, and so on.
    """
    code = np.zeros((len(named), features))
    longest = max((len(items) for items in named), default=1) or 1
    keys = []
    for i, items in enumerate(named):
        for rank, item in enumerate(items):
            j, sign = item if isinstance(item, tuple) else (item, 1)
            code[i, j] = sign * (longest - rank) / longest
        keys.append((items, items[:1]) if longest > 1 else (items,))
    return Explanation(tuple(keys), code)
