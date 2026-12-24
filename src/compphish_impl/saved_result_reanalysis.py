"""Step 24: post hoc reanalysis of saved results. No detector is loaded or queried.

It reads the saved query histories of Steps 7, 15, 19 and 20 and reports
success against total queries, the precision of two failed requirements, and
success against the query limit. It needs only NumPy.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path
from statistics import NormalDist

import numpy as np

from .cue_aware_verification import recount

LIMIT = 20            # every candidate of a page has been tried by then
MARGIN = 5.0          # points; the margin used in Step 20
REPLICATES = 10_000
SEED = 20261230
DETECTORS = ("logistic_regression", "gradient_boosting")


class ReanalysisError(ValueError):
    """A saved record does not reproduce the published total."""


def _require(ok: bool, message: str) -> None:
    if not ok:
        raise ReanalysisError(message)


def read_rows(path: Path, expected_sha256: str) -> list[dict]:
    data = path.read_bytes()
    _require(hashlib.sha256(data).hexdigest() == expected_sha256, f"{path.name} is not the recorded file")
    return [json.loads(line) for line in data.decode("utf-8").splitlines()]


class Groups:
    """Resamples whole connected groups; every statistic is a ratio of page sums."""

    def __init__(self, groups: list[str], replicates: int = REPLICATES, seed: int = SEED):
        names, self.index = np.unique(np.asarray(groups), return_inverse=True)
        self.count = len(names)
        draws = np.random.default_rng(seed).integers(0, self.count, size=(replicates, self.count))
        self.weights = np.stack([np.bincount(draw, minlength=self.count) for draw in draws])

    def sums(self, values) -> np.ndarray:
        return self.weights @ np.bincount(self.index, weights=np.asarray(values, float), minlength=self.count)

    def mean(self, values, level: float) -> dict:
        values = np.asarray(values, float)
        estimates = 100 * self.sums(values) / self.sums(np.ones(len(values)))
        low, high = np.quantile(estimates, [(1 - level) / 2, (1 + level) / 2])
        return {"points": 100 * float(values.mean()), "interval": [float(low), float(high)],
                "interval_level": level, "standard_error": float(estimates.std(ddof=1))}


# --- Success against the query limit ----------------------------------------

def flipped(queries: np.ndarray, limit: int) -> np.ndarray:
    """``queries`` holds the queries used to flip a page, or 0 if it never flipped."""
    return (queries > 0) & (queries <= limit)


def advantage_curve(first: np.ndarray, second: np.ndarray, groups: Groups, level: float) -> dict:
    """The paired difference at every limit, and where it stops mattering."""
    curve = {limit: groups.mean(flipped(first, limit).astype(float) - flipped(second, limit), level)
             for limit in range(2, LIMIT + 1)}

    def from_here_on(test) -> int | None:
        last = None
        for limit in range(LIMIT, 1, -1):
            if not test(curve[limit]):
                break
            last = limit
        return last
    return {"by_limit": {str(limit): value for limit, value in curve.items()},
            "largest_at": max(curve, key=lambda limit: curve[limit]["points"]),
            "estimate_within_margin_from": from_here_on(lambda c: abs(c["points"]) < MARGIN),
            "interval_within_margin_from": from_here_on(lambda c: max(map(abs, c["interval"])) < MARGIN),
            "no_difference_from": from_here_on(lambda c: c["points"] == 0 and c["interval"] == [0.0, 0.0])}


def vector_queries(rows: list[dict], arm: str) -> np.ndarray:
    """Exact queries to the first flip in Step 19, from the one-change history."""
    result = []
    for row in rows:
        saved = row["arms"][arm]
        success, used = saved["cells"]["1x40"]
        _require(used == len(saved["one_coordinate_history"]) + 1, "History length mismatch")
        result.append(used if success else 0)
    return np.array(result)


def budget_curves(traces: list[dict], aggregate: dict) -> dict:
    result: dict = {}
    for study, others in (("first_available", ("S", "V")), ("random_distinct", ("R",))):
        result[study] = {}
        for model in DETECTORS:
            rows = [row for row in traces if (row["study"], row["model"]) == (study, model) and row["matched"]]
            published = aggregate["studies"][study]["models"][model]
            _require(len(rows) == published["matched_rows"], "Matched row mismatch")
            queries = {arm: vector_queries(rows, arm) for arm in ("M", *others)}
            for arm, values in queries.items():
                for limit in (5, 10, 20, 40):
                    _require(int(flipped(values, limit).sum()) ==
                             published["matched_arms"][arm][f"1x{limit}"]["successes"], "Flip count mismatch")
            groups = Groups([row["group"] for row in rows])
            result[study][model] = {
                "pages": len(rows), "groups": groups.count,
                "success_percent": {arm: {str(limit): 100 * float(flipped(values, limit).mean())
                                          for limit in range(2, LIMIT + 1)} for arm, values in queries.items()},
                **{f"M_minus_{arm}": advantage_curve(queries["M"], queries[arm], groups, 0.975)
                   for arm in others}}
    return result


# --- Total queries, learning included ---------------------------------------

def spent(queries: np.ndarray, available: np.ndarray, limit: int) -> np.ndarray:
    """Verdicts used on each page, including the first one, under a per-page limit."""
    return np.where(flipped(queries, limit), queries, np.minimum(limit, available + 1))


def break_even(learning: float, trained: tuple, other: tuple):
    """Pages to attack before learning lowers the verdicts per flipped page. inf means never."""
    trained_cost, trained_success = trained
    other_cost, other_success = other
    saved = trained_success * other_cost / other_success - trained_cost
    return np.where(saved > 0, learning / np.where(saved > 0, saved, 1), np.inf)


def total_queries(pages: list[dict], orders: list[dict], aggregate: dict) -> dict:
    result = {}
    for model in DETECTORS:
        mine = [page for page in pages if page["model"] == model]
        published = aggregate["detectors"][model]
        replayed = recount(mine, [row for row in orders if row["model"] == model], LIMIT)
        available = np.array([len(page["available"]) for page in mine])
        groups = Groups([page["group"] for page in mine])
        one = groups.sums(np.ones(len(mine)))
        arms = {}
        for name in ("untrained_none", "untrained_cue", "trained_none", "trained_one_cue"):
            runs = [np.array(run) for run in replayed[name]]
            arms[name] = {}
            for limit in (5, LIMIT):
                success = np.mean([flipped(run, limit) for run in runs], axis=0)
                cost = np.mean([spent(run, available, limit) for run in runs], axis=0)
                _require(abs(100 * success.mean() - published["arms"][name]["success_percent"][str(limit)]) < 1e-9,
                         "Success mismatch")
                arms[name][limit] = (cost, success)
        per_page = float(available.mean())
        size = 300
        learning = size * per_page
        comparisons = {}
        for name in ("untrained_none", "untrained_cue"):
            comparisons[name] = {}
            for limit in (5, LIMIT):
                trained, other = arms["trained_none"][limit], arms[name][limit]
                estimate = float(break_even(learning, *[tuple(v.mean() for v in pair) for pair in (trained, other)]))
                draws = break_even(learning, *[tuple(groups.sums(v) / one for v in pair) for pair in (trained, other)])
                low, high = np.quantile(draws, [0.025, 0.975], method="nearest")
                comparisons[name][str(limit)] = {
                    key: (float(value) if np.isfinite(value) else None)
                    for key, value in (("pages", estimate), ("low_95", low), ("high_95", high))}
        curve = published["A"]["training_curve_percent"]
        result[model] = {
            "evaluated_pages": len(mine),
            "changes_per_evaluated_page": {"mean": per_page, "minimum": int(available.min()),
                                           "maximum": int(available.max())},
            "learning_curve": [{"learning_pages": int(n),
                                "learning_verdicts_estimated": int(n) * per_page,
                                "learning_verdicts_range": [int(n) * int(available.min()), int(n) * int(available.max())],
                                "success_at_five_no_cue": curve["none"][n],
                                "success_at_five_one_cue": curve["one_cue"][n]}
                               for n in sorted(curve["none"], key=int)],
            "no_learning": {name: {str(limit): 100 * float(flipped(np.array(replayed[name][0]), limit).mean())
                                   for limit in range(2, LIMIT + 1)} for name in ("untrained_none", "untrained_cue")},
            "best_possible_percent": published["arms"]["perfect_hint"]["success_percent"]["5"],
            "target_page_cost": {name: {str(limit): {
                "verdicts_per_page": float(cost.mean()), "success_percent": 100 * float(success.mean()),
                "verdicts_per_flipped_page": float(cost.mean() / success.mean())}
                for limit, (cost, success) in by_limit.items()} for name, by_limit in arms.items()},
            "break_even_pages_for_300_learning_pages": comparisons}
    return result


# --- Precision of the two failed requirements -------------------------------

def power(effect: float, standard_error: float, level: float) -> float:
    """Chance that the two-sided interval excludes zero on the correct side."""
    normal = NormalDist()
    return normal.cdf(effect / standard_error - normal.inv_cdf((1 + level) / 2))


def precision(standard_error: float, level: float) -> dict:
    normal = NormalDist()
    return {"power_for_true_effect": {str(points): power(points, standard_error, level) for points in (5, 10, 15, 20)},
            "effect_detected_with_80_percent_power":
                (normal.inv_cdf((1 + level) / 2) + normal.inv_cdf(0.8)) * standard_error}


def random_cue_precision(traces: list[dict], aggregate: dict) -> dict:
    result, matched, detected = {}, {}, {}
    for model in DETECTORS:
        rows = [row for row in traces if (row["study"], row["model"]) == ("random_distinct", model)]
        detected[model] = {row["group"] for row in rows}
        rows = [row for row in rows if row["matched"]]
        difference = (flipped(vector_queries(rows, "M"), 5).astype(float) - flipped(vector_queries(rows, "R"), 5))
        matched[model] = [(row["serial"], row["group"], value) for row, value in zip(rows, difference)]
        groups = Groups([row["group"] for row in rows])
        estimate = groups.mean(difference, 0.975)
        published = aggregate["studies"]["random_distinct"]["models"][model]["primary"]
        _require(abs(estimate["points"] - published["difference_points"]) < 1e-9, "Difference mismatch")
        sizes = np.array(sorted(Counter(row["group"] for row in rows).values(), reverse=True))
        half = published["interval_half_width_points"]
        result[model] = {
            "matched_pages": len(rows), "matched_groups": groups.count, "detected_groups": len(detected[model]),
            "largest_groups": sizes[:3].tolist(),
            "effective_groups": float(sizes.sum() ** 2 / (sizes ** 2).sum()),
            "estimate": estimate, "published_half_width": half,
            "groups_needed_for_eight_point_half_width": groups.count * (half / 8) ** 2,
            **precision(estimate["standard_error"], 0.975)}
    # The only pooling the saved rows allow: both detectors, resampling each group once.
    pooled = [item for model in DETECTORS for item in matched[model]]
    groups = Groups([group for _, group, _ in pooled])
    estimate = groups.mean([value for _, _, value in pooled], 0.95)
    result["both_detectors_pooled"] = {
        "page_and_detector_pairs": len(pooled), "distinct_pages": len({serial for serial, _, _ in pooled}),
        "matched_groups": groups.count, "detected_groups": len(set.union(*detected.values())),
        "estimate": estimate, "half_width": (estimate["interval"][1] - estimate["interval"][0]) / 2,
        **precision(estimate["standard_error"], 0.95)}
    return result


def headroom_pages(traces: list[dict], page_key: str, group_key: str) -> list[tuple[str, float, float]]:
    """Per page of the URL-character detector: group, flipped by any edit but not by T at five, M minus T at five."""
    outcomes: dict = defaultdict(dict)
    group = {}
    for row in traces:
        if row["model"] == "url_char_numeric" and row["arm"] in ("V", "M"):
            outcomes[row[page_key]][row["arm"], row["budget"]] = bool(row["success"])
            group[row[page_key]] = row[group_key]
    return [(group[page], float(o["V", 20]) - o["V", 5], float(o["M", 5]) - o["V", 5])
            for page, o in outcomes.items()]


def headroom_precision(archives: dict[str, list[tuple[str, float, float]]]) -> dict:
    result = {}
    # Groups of the two archives never overlap, so the prefix only prevents equal names.
    pooled = [(f"{name}:{group}", *rest) for name, rows in archives.items() for group, *rest in rows]
    for name, rows in {**archives, "both_archives_pooled": pooled}.items():
        groups = Groups([row[0] for row in rows])
        room = groups.mean([row[1] for row in rows], 0.95)
        result[name] = {"pages": len(rows), "groups": groups.count,
                        "pages_left_for_a_cue": int(sum(row[1] for row in rows)), "headroom": room,
                        "required_points": MARGIN, "requirement_met": room["points"] >= MARGIN,
                        "resamples_meeting_requirement": float(np.mean(
                            100 * groups.sums([row[1] for row in rows]) / groups.sums(np.ones(len(rows))) >= MARGIN)),
                        "M_minus_T_at_five": groups.mean([row[2] for row in rows], 0.95)}
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=Path, default=Path(".runs"))
    parser.add_argument("--manifests", type=Path, default=Path("data/manifests"))
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)

    def published(name: str) -> dict:
        return json.loads((args.manifests / name).read_text(encoding="utf-8"))
    step07, step15 = published("step07_offline_source_attacks_aggregate.json"), published(
        "step15_phish360_dev_attacks_aggregate.json")
    step19, step20 = published("step19_compphish_vector_studies_aggregate.json"), published(
        "step20_cue_aware_vector_aggregate.json")
    inputs = {
        "step07": (args.runs / "step07-attacks-final/attack_traces.jsonl", step07["attack_traces_sha256"]),
        "step15": (args.runs / "step15-phish360-dev-attacks-clean/private_attack_traces.jsonl",
                   step15["private_attack_traces_sha256"]),
        "step19": (args.runs / "step19-vector-studies/traces.jsonl", step19["private_traces_sha256"]),
        "step20_pages": (args.runs / "step20-cue-aware-vector/private_pages.jsonl", step20["private_pages_sha256"]),
        "step20_orders": (args.runs / "step20-cue-aware-vector/private_orders.jsonl", step20["private_orders_sha256"])}
    vector = read_rows(*inputs["step19"])
    archives = {"compphish": headroom_pages(read_rows(*inputs["step07"]), "serial", "group"),
                "phish360": headroom_pages(read_rows(*inputs["step15"]), "row_id", "group_id")}
    result = {
        "schema_version": 1, "status": "post_hoc_reanalysis_of_saved_results",
        "detector_queries_made": 0, "phish360_held_out_opened": False,
        "bootstrap": {"unit": "connected_group", "replicates": REPLICATES, "seed": SEED},
        "input_sha256": {name: digest for name, (_, digest) in inputs.items()},
        "total_queries": total_queries(read_rows(*inputs["step20_pages"]), read_rows(*inputs["step20_orders"]), step20),
        "random_cue_precision": random_cue_precision(vector, step19),
        "headroom_precision": headroom_precision(archives),
        "budget_curves": budget_curves(vector, step19)}
    result = json.loads(json.dumps(result, allow_nan=False), parse_float=lambda text: round(float(text), 4))
    with args.output.open("x", encoding="utf-8") as stream:
        stream.write(json.dumps(result, indent=1, sort_keys=True, allow_nan=False) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
