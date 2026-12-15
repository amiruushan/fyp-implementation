"""Independent arithmetic and pairing checks for private Step 15 traces."""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from pathlib import Path

from .cue_audit import MODELS
from .phish360_dev_attacks import ARMS
from .provenance import sha256_file


class Phish360TraceError(ValueError):
    """A private attack trace or public aggregate violates the protocol."""


def verify_phish360_attack_traces(aggregate_path: Path, trace_path: Path) -> dict:
    aggregate = json.loads(aggregate_path.read_text(encoding="utf-8"))
    if sha256_file(trace_path) != aggregate["private_attack_traces_sha256"]:
        raise Phish360TraceError("Private trace hash differs from aggregate")
    budgets = aggregate["budgets_including_initial"]
    pairs = defaultdict(dict)
    counts = defaultdict(Counter)
    rows = 0
    with trace_path.open(encoding="utf-8") as stream:
        for line in stream:
            trace = json.loads(line)
            rows += 1
            model, arm, budget = trace["model"], trace["arm"], trace["budget"]
            if model not in MODELS or arm not in ARMS or budget not in budgets:
                raise Phish360TraceError("Unknown model, arm, or budget")
            candidates = tuple(trace["candidate_ids"])
            history = trace["history"]
            if (len(candidates) != len(set(candidates)) or
                    trace["candidate_count"] != len(candidates) or
                    trace["queries"] != 1 + len(history) or
                    trace["queries"] > budget or
                    len(history) != len({item["edit"] for item in history}) or
                    any(item["edit"] not in candidates or type(item["verdict"]) is not bool
                        for item in history) or
                    any(item["verdict"] is False for item in history[:-1]) or
                    type(trace["success"]) is not bool):
                raise Phish360TraceError("Invalid query count or binary history")
            success = bool(history) and history[-1]["verdict"] is False
            reason = ("flipped_negative" if success else
                      "candidate_exhausted" if len(history) == len(candidates) and
                      trace["queries"] < budget else "budget_exhausted")
            if trace["success"] != success or trace["stop_reason"] != reason:
                raise Phish360TraceError("Success or stop reason differs from binary history")
            key = (model, trace["row_id"], budget)
            if arm in pairs[key]:
                raise Phish360TraceError("Duplicate arm for a paired start")
            pairs[key][arm] = trace
            count = counts[(model, arm, budget)]
            count["starts"] += 1
            count["successes"] += success
            count["queries_total"] += trace["queries"]
            count[f"stop_{reason}"] += 1
    if rows != aggregate["row_trace_count"]:
        raise Phish360TraceError("Trace row count differs from aggregate")

    paired = defaultdict(Counter)
    by_model_primary = defaultdict(lambda: {"groups": [], "V": [], "M": []})
    primary_budget = aggregate["primary_budget_including_initial"]
    for (model, row_id, budget), arms in pairs.items():
        if set(arms) != set(ARMS):
            raise Phish360TraceError("Incomplete paired arm set")
        if len({tuple(trace["candidate_ids"]) for trace in arms.values()}) != 1:
            raise Phish360TraceError("Paired arms use different candidates")
        if len({trace["group_id"] for trace in arms.values()}) != 1:
            raise Phish360TraceError("Paired group identifiers differ")
        V = arms["V"]["success"]
        for arm in ARMS:
            if arm == "V":
                continue
            A = arms[arm]["success"]
            key = (model, arm, budget)
            label = "both_success" if A and V else "arm_only" if A else "v_only" if V else "both_fail"
            paired[key][label] += 1
        if arms["M"]["cue_feature"] is None:
            if (arms["M"]["history"] != arms["V"]["history"] or
                    arms["M"]["success"] != V):
                raise Phish360TraceError("M no-cue fallback differs from V")
        if budget == primary_budget:
            sample = by_model_primary[model]
            sample["groups"].append(arms["V"]["group_id"])
            sample["V"].append(V)
            sample["M"].append(arms["M"]["success"])

    for model in MODELS:
        summary = aggregate["models"][model]
        for arm in ARMS:
            for budget in budgets:
                actual = counts[(model, arm, budget)]
                if dict(actual) != summary["arms"][arm][str(budget)] or actual["starts"] != summary["starts"]:
                    raise Phish360TraceError("Arm aggregate arithmetic differs")
                if arm == "V":
                    continue
                expected = summary["paired_vs_V"][arm][str(budget)]
                observed = paired[(model, arm, budget)]
                if any(observed[key] != expected[key] for key in
                       ("both_success", "arm_only", "v_only", "both_fail")):
                    raise Phish360TraceError("Paired discordance differs")
                if abs(expected["difference_points"] -
                       100 * (observed["arm_only"] - observed["v_only"]) / summary["starts"]) > 1e-10:
                    raise Phish360TraceError("Paired percentage-point difference differs")
        sample = by_model_primary[model]
        if (len(sample["V"]) != summary["starts"] or
                len(set(sample["groups"])) != summary["development_groups"] or
                abs((sum(sample["M"]) - sum(sample["V"])) / summary["starts"] -
                    summary["primary_M_minus_V"]["difference"]) > 1e-12 or
                summary["reachable_any_candidate_successes"] !=
                    summary["arms"]["V"][str(max(budgets))]["successes"]):
            raise Phish360TraceError("Primary all-start or reachability count differs")
    return {"verified_trace_rows": rows, "verified_paired_starts": len(pairs),
            "models": list(MODELS), "budgets": budgets,
            "no_cue_fallback_checked": True, "held_out_rows_scored": 0}
