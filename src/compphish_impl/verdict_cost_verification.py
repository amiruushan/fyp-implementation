"""Replay the Step 22 campaigns one verdict at a time, without any model or array code."""

from __future__ import annotations

import math

import numpy as np


class VerdictCostVerificationError(ValueError):
    """A saved campaign contradicts the attacker's rules or the aggregate."""


def _require(ok: bool, message: str) -> None:
    if not ok:
        raise VerdictCostVerificationError(message)


def replay_campaign(trace: dict, arm: dict, page_order: list[int], setting: dict,
                    target: int) -> tuple[int, int, list[list[int]]]:
    """Run one campaign from its definition. Returns verdicts, flips and submissions."""
    size, weight = trace["candidates"], setting["strength"]
    seen: dict[tuple, int] = {}
    hits: dict[tuple, int] = {}
    verdicts = flips = 0
    submissions = []
    for position, page in enumerate(page_order):
        verdicts += 1
        left, last = list(trace["available"][page]), size
        for _ in range(setting["page_limit"] - 1):
            if not left:
                break
            levels = [("all",), ("context", trace["context"][page]), ("last", last), ("key", arm["key"][page])]
            best, highest = None, -1.0
            for k in left:
                chance = 0.5 * (1 - arm["order"][page][k] / size)
                for level in levels:
                    chance = (weight * chance + hits.get((level, k), 0)) / (weight + seen.get((level, k), 0))
                if chance > highest:
                    best, highest = k, chance
            flipped = best in trace["flips"][page]
            for level in levels:
                seen[level, best] = seen.get((level, best), 0) + 1
                hits[level, best] = hits.get((level, best), 0) + flipped
            verdicts += 1
            submissions.append([position, best])
            left.remove(best)
            last = best
            if flipped:
                flips += 1
                break
        if flips == target:
            break
    return verdicts, flips, submissions


def verify_campaigns(config: dict, aggregate: dict, traces: list[dict]) -> dict:
    target, replayed = config["target_flips"], 0
    for trace in traces:
        reported = aggregate["detectors"][trace["model"]]
        _require(len(trace["context"]) == reported["detected_pages"], "Page count mismatch")
        _require(all(set(flips) <= set(available) for flips, available in zip(trace["flips"], trace["available"])),
                 "A flip has no available change")
        means = {}
        for name, arm in trace["arms"].items():
            costs = []
            for page_order, saved in zip(trace["page_orders"], arm["submissions"], strict=True):
                groups = [trace["groups"][page] for page in page_order]
                _require(len(set(groups)) == len(groups), "A group appears twice in one campaign")
                verdicts, flips, submissions = replay_campaign(
                    trace, arm, page_order, reported["arms"][name]["setting"], target)
                _require(submissions == saved, f"Submissions differ for {name}")
                costs.append(verdicts * target / max(flips, 1))
            replayed += len(costs)
            means[name] = math.fsum(costs) / len(costs)
            _require(math.isclose(means[name], reported["arms"][name]["mean_verdicts"], rel_tol=1e-12),
                     f"Verdict count mismatch for {name}")
        result = reported["one_cue_saving"]
        estimate = 100 * (1 - means["one_cue"] / means["none"])
        savings = [100 * (1 - cue / none) for none, cue in trace["resampled_means"]]
        _require(len(savings) == config["bootstrap"]["replicates"], "Missing resamples")
        tail = (1 - config["interval_level"]) / 2
        low, high = np.quantile(savings, [tail, 1 - tail])
        margin = config["margin_percent"]
        label = ("no_material_effect" if max(abs(low), abs(high)) < margin else
                 "positive" if low > 0 and estimate >= margin else
                 "negative" if high < 0 and estimate <= -margin else "unclear")
        _require(math.isclose(estimate, result["saving_percent"], abs_tol=1e-9)
                 and np.allclose([low, high], result["interval_percent"], atol=1e-9)
                 and label == result["label"], "Saving, interval or label mismatch")
    return {"replayed_campaigns": replayed, "recounted_savings": len(traces)}


def verify_followup(config: dict, aggregate: dict, trace: dict) -> dict:
    """Replay every saved Step 23 campaign, then recount costs, savings, intervals and labels."""
    reported, costs, replayed = aggregate["detectors"][config["main_detector"]], {}, 0
    _require(all(len(order) == config["pages_per_campaign"] for order in trace["page_orders"]),
             "Campaigns differ in length")
    for name, arm in trace["arms"].items():
        use = reported["arms"][name]["use"]
        _require(use["page_limit"] == config["page_query_limit"] and use["strength"] == reported["learning_strength"],
                 "Attackers have different limits or learning weights")
        for i, page_order in enumerate(trace["page_orders"]):
            _require(len({trace["groups"][page] for page in page_order}) == len(page_order),
                     "A group appears twice in one campaign")
            verdicts, flips, _ = replay_campaign(trace, arm["views"][i % len(arm["views"])], page_order, use,
                                                 len(page_order) + 1)
            _require((verdicts, flips) == (arm["verdicts"][i], arm["flipped"][i]), f"Campaign differs for {name}")
            replayed += 1
        costs[name] = sum(arm["verdicts"]) / sum(arm["flipped"])
        _require(math.isclose(costs[name], reported["arms"][name]["verdicts_per_flip"], rel_tol=1e-12),
                 f"Cost mismatch for {name}")
    _require(len(trace["resampled"]) == config["bootstrap"]["replicates"], "Missing resamples")
    tail, margin = (1 - config["interval_level"]) / 2, config["margin_percent"]
    for name, result in reported["contrasts"].items():
        one, other = name.split("_against_")
        estimate = 100 * (1 - costs[one] / costs[other])
        low, high = np.quantile([100 * (1 - row[one] / row[other]) for row in trace["resampled"]], [tail, 1 - tail])
        label = ("no_material_effect" if max(abs(low), abs(high)) < margin else
                 "positive" if low > 0 and estimate >= margin else
                 "negative" if high < 0 and estimate <= -margin else "unclear")
        _require(math.isclose(estimate, result["saving_percent"], abs_tol=1e-9)
                 and np.allclose([low, high], result["interval_percent"], atol=1e-9)
                 and label == result["label"], "Saving, interval or label mismatch")
    return {"replayed_campaigns": replayed, "recounted_savings": len(reported["contrasts"])}
