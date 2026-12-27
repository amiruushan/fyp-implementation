"""Independent recount of Step 25 from the saved orders, without the study's own loss code."""

from __future__ import annotations

import math

import numpy as np


class FirstCueVerificationError(ValueError):
    """A saved order is not a legal attack, or a reported number does not follow from it."""


def _replay(order, available, flips, first: set[int], limit: int) -> int:
    """Check one order and return its query count, 0 without a flip."""
    tried = [int(k) for k in order if k >= 0]
    if (len(tried) != len(set(tried)) or any(not available[k] for k in tried)
            or [int(k) for k in order[:len(tried)]] != tried):
        raise FirstCueVerificationError("An order repeats, skips or invents a candidate")
    if first and set(tried[:len(first)]) - first:
        raise FirstCueVerificationError("The forced candidates did not go first")
    if any(flips[k] for k in tried[:-1]):
        raise FirstCueVerificationError("An order continues after a flip")
    flipped = bool(tried) and bool(flips[tried[-1]])
    if not flipped and len(tried) != min(limit - 1, int(available.sum())):
        raise FirstCueVerificationError("An order stops too early")
    return len(tried) + 1 if flipped else 0


def verify_first_cues(saved: dict, summary: dict, tolerance: float = 1e-9) -> dict:
    available, flips, owner = saved["available"], saved["flips"], saved["slot_feature"]
    base, single, block = saved["base"], saved["single"], saved["block"]
    draws, pages, tries = base.shape
    limit = tries + 1
    nameable = saved.get("observed_nameable")
    budgets = [int(budget) for budget in summary["by_queries"]]
    sums = {(b, label, kind): 0.0 for b in budgets
            for label in summary["by_queries"][str(b)]["worst_loss"] for kind in ("draw_aware", "draw_blind")}
    replayed = 0
    for i in range(pages):
        plain = [_replay(base[d, i], available[i], flips[i], set(), limit) for d in range(draws)]
        by_candidate, by_block, chosen = {}, {}, {}
        for k in np.flatnonzero(available[i]):
            by_candidate[int(k)] = [_replay(single[d, i, k], available[i], flips[i], {int(k)}, limit)
                                    for d in range(draws)]
        for j in sorted({int(owner[k]) for k in by_candidate}):
            members = {k for k in by_candidate if owner[k] == j}
            by_block[j] = [_replay(block[d, i, j], available[i], flips[i], members, limit) for d in range(draws)]
            chosen[j] = [int(block[d, i, j, 0]) for d in range(draws)]
        replayed += draws * (1 + len(by_candidate) + len(by_block))
        cues = {"feature": {j: [by_candidate[first[d]][d] for d in range(draws)] for j, first in chosen.items()},
                "candidate": by_candidate, "whole_feature": by_block}
        if nameable is not None:
            cues["nameable_feature"] = {j: values for j, values in cues["feature"].items() if nameable[i, j]}
        for b in budgets:
            def won(count: int) -> int:
                return int(0 < count <= b)
            for label, options in cues.items():
                if not options:
                    continue
                losses = [[won(plain[d]) - won(values[d]) for d in range(draws)] for values in options.values()]
                sums[b, label, "draw_aware"] += sum(max(row[d] for row in losses) for d in range(draws)) / draws
                sums[b, label, "draw_blind"] += max(sum(row) / draws for row in losses)
    for (b, label, kind), total in sums.items():
        reported = summary["by_queries"][str(b)]["worst_loss"][label][kind]["points"]
        if not math.isclose(100 * total / pages, reported, abs_tol=tolerance):
            raise FirstCueVerificationError(f"{label} {kind} at {b} queries does not follow from the orders")
    return {"replayed_orders": replayed, "recounted_losses": len(sums), "passed": True}
