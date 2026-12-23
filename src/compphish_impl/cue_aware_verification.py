"""Recount the Step 20 and Step 21 aggregates from saved query orders, without any model."""

from __future__ import annotations

import math
from collections import defaultdict

import numpy as np


class CueAwareVerificationError(ValueError):
    """A saved record contradicts the search rules or the aggregate."""


def _require(ok: bool, message: str) -> None:
    if not ok:
        raise CueAwareVerificationError(message)


def replay(pages: list[dict], tried: list[list[int]], limit: int) -> list[int]:
    """Check every query order against the saved verdicts and return queries to flip."""
    _require(len(pages) == len(tried), "Query orders do not cover every page")
    queries = []
    for page, order in zip(pages, tried):
        available, flips = set(page["available"]), set(page["flips"])
        _require(len(set(order)) == len(order) and set(order) <= available, "Repeated or unavailable candidate")
        _require(len(order) < limit, "Query limit exceeded")
        _require(not flips & set(order[:-1]), "Search continued after a flip")
        flipped = bool(order) and order[-1] in flips
        _require(flipped or len(order) == min(limit - 1, len(available)), "Search stopped early")
        queries.append(len(order) + 1 if flipped else 0)
    return queries


def recount(pages: list[dict], orders: list[dict], limit: int) -> dict[str, list[list[int]]]:
    """Queries to flip for every arm, one list per draw."""
    result: dict[str, list[list[int]]] = defaultdict(list)
    for row in orders:
        _require(row["draw"] == len(result[row["arm"]]), "Missing or repeated draw")
        result[row["arm"]].append(replay(pages, row["tried"], limit))
    return dict(result)


def page_rates(runs: list[list[int]], budget: int) -> list[float]:
    return [sum(0 < run[i] <= budget for run in runs) / len(runs) for i in range(len(runs[0]))]


def check_arms(reported: dict, queries: dict, budgets: list[int]) -> None:
    _require(set(reported) == set(queries), "Arms differ from the aggregate")
    for arm, runs in queries.items():
        _require(reported[arm]["draws"] == len(runs), "Draw count mismatch")
        for budget in budgets:
            rates = page_rates(runs, budget)
            _require(math.isclose(100 * sum(rates) / len(rates), reported[arm]["success_percent"][str(budget)],
                                  abs_tol=1e-9), f"Success mismatch for {arm}")


def check_contrast(reported: dict, values: list[float], groups: list[str], seed: int,
                   replicates: int, margin: float) -> None:
    """Recompute an interval from multinomial group counts, an equivalent form of the bootstrap."""
    _require(math.isclose(100 * sum(values) / len(values), reported["difference_points"], abs_tol=1e-9),
             "Paired difference mismatch")
    by_group: dict[str, list[float]] = defaultdict(list)
    for group, value in zip(groups, values):
        by_group[group].append(value)
    names = sorted(by_group)
    _require(len(names) == reported["groups"], "Group count mismatch")
    sums, sizes = (np.array([f(by_group[name]) for name in names]) for f in (sum, len))
    draws = np.random.default_rng(seed).integers(0, len(names), size=(replicates, len(names)))
    weights = np.stack([np.bincount(draw, minlength=len(names)) for draw in draws])
    tail = (1 - reported["interval_level"]) / 2
    low, high = 100 * np.quantile((weights @ sums) / (weights @ sizes), [tail, 1 - tail])
    _require(np.allclose([low, high], reported["interval_points"], atol=1e-9), "Interval mismatch")
    estimate = reported["difference_points"]
    expected = ("no_material_effect" if max(abs(low), abs(high)) < margin else
                "positive" if low > 0 and estimate >= margin else
                "negative" if high < 0 and estimate <= -margin else "unclear")
    _require(expected == reported["label"], "Label mismatch")


def difference(one: list[float], other: list[float]) -> list[float]:
    return [a - b for a, b in zip(one, other)]


def verify_vector_run(config: dict, aggregate: dict, pages: list[dict], orders: list[dict]) -> dict:
    budgets, budget = config["query_budgets"], config["primary_queries"]
    contrasts = 0
    for model, reported in aggregate["detectors"].items():
        mine = [page for page in pages if page["model"] == model]
        _require(len(mine) == reported["detected"]["evaluated_pages"], "Page count mismatch")
        queries = recount(mine, [row for row in orders if row["model"] == model], max(budgets))
        check_arms(reported["arms"], queries, budgets)
        rates = {arm: page_rates(runs, budget) for arm, runs in queries.items()}
        _require(all((run[i] == 2) == bool(page["flips"]) for run in queries["perfect_hint"]
                     for i, page in enumerate(mine)), "The perfect hint missed a reachable page")
        trained = difference(rates["trained_one_cue"], rates["trained_none"])
        untrained = difference(rates["untrained_cue"], rates["untrained_none"])
        checks = [(reported["A"]["trained_cue_gain"], trained),
                  (reported["A"]["untrained_cue_gain"], untrained),
                  (reported["A"]["drop_in_gain"], difference(untrained, trained))]
        checks += [(reported["B"]["contrasts"][f"{arm}_minus_{other}"],
                    difference(rates[f"trained_{arm}"], rates[f"trained_{other}"]))
                   for arm, other in config["experiments"]["B"]["contrasts"]]
        for contrast, values in checks:
            check_contrast(contrast, values, [page["group"] for page in mine], config["bootstrap"]["seed"],
                           config["bootstrap"]["replicates"], config["margin_points"])
        contrasts += len(checks)
    return {"replayed_query_orders": sum(len(row["tried"]) for row in orders), "recounted_contrasts": contrasts}


def verify_source_run(config: dict, aggregate: dict, pages: list[dict], orders: list[dict]) -> dict:
    budgets, budget = config["query_budgets"], config["primary_queries"]
    contrasts = 0
    for model, reported in aggregate["detectors"].items():
        mine = [page for page in pages if page["model"] == model]
        _require(len(mine) == reported["detected"]["evaluated_pages"], "Page count mismatch")
        queries = recount(mine, [row for row in orders if row["model"] == model], max(budgets))
        check_arms(reported["arms"], queries, budgets)
        rates = {arm: page_rates(runs, budget) for arm, runs in queries.items()}
        _require(all((run[i] == 2) == bool(page["flips"]) for run in queries["perfect_hint"]
                     for i, page in enumerate(mine)), "The perfect hint missed a reachable page")
        room = difference(rates["perfect_hint"], rates["trained_none"])
        _require(math.isclose(100 * sum(room) / len(room), reported["room_points"], abs_tol=1e-9), "Room mismatch")
        _require(math.isclose(sum(bool(page["cues"]) for page in mine) / len(mine), reported["cue_coverage"],
                              abs_tol=1e-12), "Cue coverage mismatch")
        for name, contrast in reported["contrasts"].items():
            arm, other = name.split("_minus_")
            check_contrast(contrast, difference(rates[arm], rates[other]), [page["group"] for page in mine],
                           config["bootstrap"]["seed"], config["bootstrap"]["replicates"], config["margin_points"])
            contrasts += 1
    _require(aggregate["main_result"] == aggregate["detectors"][config["main_detector"]]["contrasts"][
        "trained_one_cue_minus_trained_none"], "Main result mismatch")
    return {"replayed_query_orders": sum(len(row["tried"]) for row in orders), "recounted_contrasts": contrasts}
