"""Independent private-trace arithmetic and exact Step 15 source replay check."""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from pathlib import Path

from .cue_audit import MODELS
from .phish360_dev_attacks import ARMS
from .phish360_representation_bridge import REPRESENTATIONS
from .provenance import sha256_file


class BridgeTraceError(ValueError):
    """A bridge trace or its published aggregate is inconsistent."""


def verify_bridge_traces(aggregate_path: Path, bridge_trace_path: Path,
                         step15_trace_path: Path) -> dict:
    aggregate = json.loads(aggregate_path.read_text(encoding="utf-8"))
    if (sha256_file(bridge_trace_path) != aggregate["private_bridge_traces_sha256"]
            or sha256_file(step15_trace_path) != aggregate["input_sha256"]["step15_private_trace"]):
        raise BridgeTraceError("Private trace hash differs from aggregate")
    if (aggregate["held_out_rows_scored"] != 0 or
            aggregate["held_out_attack_outcomes_opened"] is not False):
        raise BridgeTraceError("Held-out access recorded")
    budgets = aggregate["budgets_including_initial"]
    primary = aggregate["primary_budget_including_initial"]
    source = {}
    with step15_trace_path.open(encoding="utf-8") as stream:
        for line in stream:
            row = json.loads(line)
            key = (row["model"], row["row_id"], row["arm"], row["budget"])
            if key in source:
                raise BridgeTraceError("Duplicate Step 15 trace key")
            source[key] = row

    counts = defaultdict(Counter)
    pairs = defaultdict(dict)
    bridge_rows = 0
    full_source_matches = 0
    with bridge_trace_path.open(encoding="utf-8") as stream:
        for line in stream:
            row = json.loads(line)
            bridge_rows += 1
            model, rep, arm, budget = (row["model"], row["representation"],
                                        row["arm"], row["budget"])
            if model not in MODELS or rep not in REPRESENTATIONS or arm not in ARMS or budget not in budgets:
                raise BridgeTraceError("Unknown model, representation, arm, or budget")
            key = (model, row["row_id"], arm, budget)
            base = source.get(key)
            if base is None or base["group_id"] != row["group_id"]:
                raise BridgeTraceError("Unmatched Step 15 start or group")
            history = row["history"]
            candidates = set(base["candidate_ids"])
            if (row["queries"] != 1 + len(history) or row["queries"] > budget
                    or any(not isinstance(item, list) or len(item) != 2 for item in history)):
                raise BridgeTraceError("Invalid binary-query history")
            if (len(history) != len({item[0] for item in history})
                    or any(item[0] not in candidates or type(item[1]) is not bool
                           for item in history)
                    or any(item[1] is False for item in history[:-1])
                    or type(row["success"]) is not bool):
                raise BridgeTraceError("Invalid binary-query history")
            success = bool(history) and history[-1][1] is False
            if success != row["success"]:
                raise BridgeTraceError("Success differs from last binary verdict")
            reason = ("flipped_negative" if success else
                      "candidate_exhausted" if len(history) == base["candidate_count"] and
                      row["queries"] < budget else "budget_exhausted")
            count = counts[(model, rep, arm, budget)]
            count["starts"] += 1
            count["successes"] += success
            count["queries_total"] += row["queries"]
            count[f"stop_{reason}"] += 1
            pair_key = (model, rep, row["row_id"], budget)
            if arm in pairs[pair_key]:
                raise BridgeTraceError("Duplicate bridge arm")
            pairs[pair_key][arm] = (success, row["group_id"])
            if rep == "full_source":
                if (row["queries"] != base["queries"] or success != base["success"] or
                        history != [[item["edit"], item["verdict"]] for item in base["history"]]):
                    raise BridgeTraceError("Full-source query path differs from Step 15")
                full_source_matches += 1
    if bridge_rows != aggregate["private_trace_rows"] or full_source_matches != len(source):
        raise BridgeTraceError("Trace row count or Step 15 replay coverage differs")

    paired_counts = defaultdict(Counter)
    primary_by_model = defaultdict(dict)
    for (model, rep, row_id, budget), arms in pairs.items():
        if set(arms) != set(ARMS) or len({group for _, group in arms.values()}) != 1:
            raise BridgeTraceError("Incomplete or mismatched paired starts")
        v = arms["V"][0]
        for arm in ARMS:
            if arm == "V":
                continue
            a = arms[arm][0]
            count = paired_counts[(model, rep, arm, budget)]
            label = "both_success" if a and v else "arm_only" if a else "v_only" if v else "both_fail"
            count[label] += 1
        if budget == primary:
            primary_by_model[(model, rep)][row_id] = (arms["M"][0], v, arms["V"][1])

    for model in MODELS:
        summary = aggregate["models"][model]
        for rep in REPRESENTATIONS:
            for arm in ARMS:
                for budget in budgets:
                    actual = dict(counts[(model, rep, arm, budget)])
                    if actual != summary["arms"][rep][arm][str(budget)]:
                        raise BridgeTraceError("Arm success or query arithmetic differs")
                    if arm == "V":
                        continue
                    expected = summary["paired_vs_V"][rep][arm][str(budget)]
                    paired = paired_counts[(model, rep, arm, budget)]
                    if any(paired[key] != expected[key] for key in
                           ("both_success", "arm_only", "v_only", "both_fail")):
                        raise BridgeTraceError("Paired discordance differs")
                    if abs(expected["difference_points"] -
                           100 * (paired["arm_only"] - paired["v_only"]) / summary["starts"]) > 1e-10:
                        raise BridgeTraceError("Paired point difference differs")
            primary_rows = primary_by_model[(model, rep)]
            if (len(primary_rows) != summary["starts"] or
                    len({group for _, _, group in primary_rows.values()}) != summary["development_groups"] or
                    sum(int(m) - int(v) for m, v, _ in primary_rows.values()) / summary["starts"] !=
                    summary["primary_M_minus_V"][rep]["difference"] or
                    summary["reachable_starts"][rep] !=
                    summary["arms"][rep]["V"][str(max(budgets))]["successes"]):
                raise BridgeTraceError("Primary all-start or reachability count differs")
        target = primary_by_model[(model, "target_only_numeric")]
        full = primary_by_model[(model, "full_source")]
        gap = sum((int(target[key][0]) - int(target[key][1])) -
                  (int(full[key][0]) - int(full[key][1])) for key in target) / summary["starts"]
        if gap != summary["primary_target_only_minus_source_MV"]["difference"]:
            raise BridgeTraceError("Primary representation gap differs")
    return {"verified_bridge_rows": bridge_rows,
            "verified_full_source_replay_rows": full_source_matches,
            "verified_paired_sets": len(pairs), "held_out_rows_scored": 0}
