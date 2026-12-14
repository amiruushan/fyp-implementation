"""Independent arithmetic and pairing checks for Step 7 local trace files."""

from __future__ import annotations

import math
from collections import Counter, defaultdict

from .cue_audit import ARMS, MODELS


class TraceVerificationError(ValueError):
    """A row trace violates the declared attack protocol or aggregate."""


def verify_attack_traces(aggregate: dict, traces: list[dict]) -> dict:
    budgets = aggregate["budgets_including_initial"]
    if len(traces) != aggregate["row_trace_count"]:
        raise TraceVerificationError("Trace count mismatch")
    by_pair = defaultdict(dict)
    stats = defaultdict(Counter)
    for trace in traces:
        model, arm, budget = trace["model"], trace["arm"], trace["budget"]
        if model not in MODELS or arm not in ARMS or budget not in budgets:
            raise TraceVerificationError("Unexpected model, arm, or budget")
        candidates = tuple(trace["candidate_ids"])
        history = trace["history"]
        if (len(candidates) < 5 or len(candidates) != len(set(candidates))
                or trace["queries"] != len(history) + 1 or trace["queries"] > budget
                or len(history) != len({item["edit"] for item in history})
                or any(item["edit"] not in candidates for item in history)
                or any(type(item["verdict"]) is not bool for item in history)
                or any(item["verdict"] is False for item in history[:-1])
                or not math.isfinite(trace["cpu_seconds"]) or trace["cpu_seconds"] < 0
                or (trace["success"] != (bool(history) and history[-1]["verdict"] is False))):
            raise TraceVerificationError("Query or oracle history invariant failed")
        reason = ("flipped_negative" if trace["success"] else
                  "candidate_exhausted" if len(history) == len(candidates) and trace["queries"] < budget else
                  "budget_exhausted")
        if trace["stop_reason"] != reason:
            raise TraceVerificationError("Stop reason mismatch")
        key = (model, trace["serial"], budget)
        if arm in by_pair[key]:
            raise TraceVerificationError("Duplicate paired arm")
        by_pair[key][arm] = trace
        counts = stats[(model, arm, budget)]
        counts["starts"] += 1
        counts["successes"] += int(trace["success"])
        counts["queries_total"] += trace["queries"]
        counts[f"stop_{reason}"] += 1
    discordance = defaultdict(Counter)
    for (model, _, budget), arms in by_pair.items():
        if set(arms) != set(ARMS):
            raise TraceVerificationError("Incomplete paired arm set")
        candidate_sets = {tuple(trace["candidate_ids"]) for trace in arms.values()}
        if len(candidate_sets) != 1:
            raise TraceVerificationError("Candidate sets differ among paired arms")
        v = arms["V"]["success"]
        for arm in ARMS:
            if arm == "V":
                continue
            a = arms[arm]["success"]
            label = "both_success" if a and v else "arm_only" if a else "v_only" if v else "both_fail"
            discordance[(model, arm, budget)][label] += 1
            if arm == "M" and arms[arm]["cue_feature"] is None:
                if (arms[arm]["history"] != arms["V"]["history"]
                        or a != v):
                    raise TraceVerificationError("M no-cue fallback differs from V")
    for model in MODELS:
        for arm in ARMS:
            for budget in budgets:
                expected_arm = aggregate["models"][model]["arms"][arm][str(budget)]
                if stats[(model, arm, budget)] != expected_arm:
                    raise TraceVerificationError("Arm aggregate arithmetic mismatch")
                if stats[(model, arm, budget)]["starts"] != aggregate["models"][model]["starts"]:
                    raise TraceVerificationError("Start denominator mismatch")
                if arm == "V":
                    continue
                expected = aggregate["models"][model]["paired_vs_V"][arm][str(budget)]
                actual = discordance[(model, arm, budget)]
                if any(actual[key] != expected[key] for key in
                       ("both_success", "arm_only", "v_only", "both_fail")):
                    raise TraceVerificationError("Paired discordance mismatch")
                difference = 100 * (actual["arm_only"] - actual["v_only"]) / aggregate["models"][model]["starts"]
                if abs(difference - expected["difference_points"]) > 1e-10:
                    raise TraceVerificationError("Paired difference mismatch")
    return {"verified_trace_rows": len(traces), "verified_pairs": len(by_pair),
            "models": list(MODELS), "budgets": budgets, "paired_arms": list(ARMS),
            "no_cue_fallback_checked": True}
