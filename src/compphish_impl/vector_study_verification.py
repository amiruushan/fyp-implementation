"""Recount the Step 19 aggregate from its private traces, without any model."""

from __future__ import annotations

import math
from collections import defaultdict

import numpy as np


class VectorVerificationError(ValueError):
    """A saved trace contradicts the search rules or the aggregate."""


def _require(ok: bool, message: str) -> None:
    if not ok:
        raise VectorVerificationError(message)


def _check_history(arm: dict, coordinate_caps: list[int], budgets: list[int]) -> None:
    history = arm["one_coordinate_history"]
    flips = [position for position, (_, _, positive) in enumerate(history) if not positive]
    _require(flips in ([], [len(history) - 1]), "Search continued after a flip")
    _require(len({(name, value) for name, value, _ in history}) == len(history),
             "A candidate was submitted twice")
    if arm["cue"] is not None:
        _require(bool(history) and history[0][0] == arm["cue"], "The cue was not tried first")
    for budget in budgets:
        success = bool(flips) and flips[0] + 2 <= budget
        queries = flips[0] + 2 if success else min(budget, len(history) + 1)
        _require(list(arm["cells"][f"1x{budget}"]) == [success, queries],
                 "Saved outcome differs from its query history")
    for cap in coordinate_caps:
        outcomes = [arm["cells"][f"{cap}x{budget}"] for budget in budgets]
        _require(all(1 <= queries <= budget for (_, queries), budget in zip(outcomes, budgets)),
                 "Query cap exceeded")
        _require(all(a[0] <= b[0] for a, b in zip(outcomes, outcomes[1:])),
                 "A larger query cap lost a flip")


def verify_vector_studies(config: dict, aggregate: dict, traces: list[dict]) -> dict:
    caps, budgets = config["changed_coordinate_caps"], config["total_query_caps_including_initial"]
    cell = "{changed_coordinates}x{total_queries}".format(**config["primary_cell"])
    _require(len(traces) == aggregate["trace_rows"], "Trace count mismatch")
    rows_by_key: dict[tuple, list[dict]] = defaultdict(list)
    seen = set()
    for row in traces:
        key = (row["study"], row["model"], row["serial"])
        _require(key not in seen, "Duplicate start")
        seen.add(key)
        for arm in row["arms"].values():
            _check_history(arm, caps, budgets)
        rows_by_key[key[:2]].append(row)

    checked = {}
    for study, spec in config["studies"].items():
        high, low = spec["primary_contrast"]
        for model, reported in aggregate["studies"][study]["models"].items():
            rows = rows_by_key.pop((study, model), [])
            matched = [row for row in rows if row["matched"]]
            _require(len(rows) == reported["detected_starts"]
                     and len(matched) == reported["matched_rows"], "Denominator mismatch")
            _require(all(row["arms"][high]["cue"] not in (None, row["arms"][low]["cue"])
                         and row["arms"][low]["cue"] is not None for row in matched),
                     "Matched cues are missing or identical")
            for arm, cells in reported["matched_arms"].items():
                for name, values in cells.items():
                    outcomes = [row["arms"][arm]["cells"][name] for row in matched]
                    _require(sum(s for s, _ in outcomes) == values["successes"]
                             and sum(q for _, q in outcomes) == values["queries_total"],
                             "Arm total mismatch")
            groups: dict[str, list[int]] = defaultdict(list)
            for row in matched:
                groups[row["group"]].append(int(row["arms"][high]["cells"][cell][0])
                                            - int(row["arms"][low]["cells"][cell][0]))
            _require(len(groups) == reported["matched_groups"], "Matched-group mismatch")
            net = sum(map(sum, groups.values()))
            primary = reported["primary"]
            _require(net == primary[f"{high}_only"] - primary[f"{low}_only"]
                     and math.isclose(100 * net / len(matched), primary["difference_points"],
                                      abs_tol=1e-10), "Paired difference mismatch")
            # Multinomial counts are an equivalent form of the index-based bootstrap.
            names = sorted(groups)
            sums = np.array([sum(groups[name]) for name in names])
            sizes = np.array([len(groups[name]) for name in names])
            draws = np.random.default_rng(spec["bootstrap_seeds"][model]).integers(
                0, len(names), size=(config["bootstrap"]["replicates"], len(names)))
            weights = np.stack([np.bincount(draw, minlength=len(names)) for draw in draws])
            interval = 100 * np.quantile((weights @ sums) / (weights @ sizes),
                                         config["bootstrap"]["quantiles"])
            _require(np.allclose(interval, primary["interval_97_5_points"], atol=1e-9),
                     "Interval mismatch")
            checked[f"{study}/{model}"] = {"matched_rows": len(matched), "net_flips": net}
    _require(not rows_by_key, "Unexpected study or model in traces")
    return {"verified_trace_rows": len(traces), "verified_contrasts": checked}
