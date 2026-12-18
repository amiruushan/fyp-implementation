"""Read-only verifier for Step 18 development traces and paired controls."""

from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path

from audit.verify_saved_phish360 import digest, original_group_interval, records, require


TARGET_BY_PREFIX = {"path_": "no_of_slashes_inpath",
                    "query_": "num_query_params",
                    "image_": "no_of_images",
                    "title_": "has_missing_title"}


def verify(config_path: Path, aggregate_path: Path, b_trace_path: Path,
           step15_trace_path: Path, membership_path: Path) -> dict:
    config = json.loads(config_path.read_text())
    aggregate = json.loads(aggregate_path.read_text())
    require(config["analysis_split"] == "development" and
            config["held_out_access_allowed"] is False and
            aggregate["held_out_rows_scored"] == 0 and
            aggregate["held_out_attack_outcomes_opened"] is False,
            "Protected split declaration differs")
    require(digest(config_path) == aggregate["input_sha256"]["config"] and
            digest(step15_trace_path) == aggregate["input_sha256"]["step15_private_trace"] and
            digest(b_trace_path) == aggregate["private_B_traces_sha256"],
            "Provenance hash differs")
    membership = {}
    for row in records(membership_path):
        if row["partition"] == "development":
            membership[row["row_id"]] = (row["group_id"], row["label"])
    controls = {}
    for trace in records(step15_trace_path):
        if trace["model"] == config["model"] and trace["arm"] in config["comparator_arms"]:
            key = (trace["row_id"], trace["budget"], trace["arm"])
            require(key not in controls, "Duplicate saved control")
            controls[key] = trace
    b_rows = {}
    counts = defaultdict(Counter)
    paired = defaultdict(Counter)
    primary_groups = defaultdict(lambda: [0, 0])
    cue_rows = set()
    abstention_rows = set()
    for trace in records(b_trace_path):
        require(trace["model"] == config["model"] and trace["arm"] == "B" and
                trace["budget"] in config["budgets_including_initial"],
                "Unknown B model, arm or budget")
        row_id, budget, group = trace["row_id"], trace["budget"], trace["group_id"]
        require(membership.get(row_id) == (group, "phish"),
                "B start differs from development membership")
        key = (row_id, budget)
        require(key not in b_rows, "Duplicate B arm")
        b_rows[key] = trace
        ids, history = trace["candidate_ids"], trace["history"]
        require(len(ids) == len(set(ids)) == trace["candidate_count"] and
                trace["queries"] == 1 + len(history) <= budget and
                all(type(h["verdict"]) is bool and h["edit"] in ids
                    for h in history) and
                len({h["edit"] for h in history}) == len(history) and
                all(h["verdict"] is True for h in history[:-1]),
                "B query accounting differs")
        success = bool(history) and history[-1]["verdict"] is False
        stop = ("flipped_negative" if success else
                "candidate_exhausted" if len(history) == len(ids) and
                trace["queries"] < budget else "budget_exhausted")
        require(trace["success"] is success and trace["stop_reason"] == stop,
                "B success or stop reason differs")
        for call in history:
            target = next((value for prefix, value in TARGET_BY_PREFIX.items()
                           if call["edit"].startswith(prefix)), None)
            require(target is not None and target in call["changed_features"] and
                    isinstance(call["url_chars_delta"], int) and
                    isinstance(call["html_chars_delta"], int),
                    "B source-edit change record differs")
        budget_counts = counts[str(budget)]
        budget_counts["starts"] += 1
        budget_counts["successes"] += success
        budget_counts["queries_total"] += trace["queries"]
        budget_counts[f"stop_{stop}"] += 1
        for arm in config["comparator_arms"]:
            control = controls.get((row_id, budget, arm))
            require(control is not None and control["group_id"] == group and
                    control["candidate_ids"] == ids, "Unmatched B/control start or candidates")
            if trace["cue_feature"] is None and arm == "V":
                require(history == control["history"], "Abstention differs from V")
            c = control["success"]
            cell = ("both_success" if success and c else
                    "B_only" if success else "comparator_only" if c else "both_fail")
            paired[(arm, str(budget))][cell] += 1
        if budget == config["primary_budget_including_initial"]:
            slot = primary_groups[group]
            slot[0] += 1
            slot[1] += int(success) - int(controls[(row_id, budget, "M")]["success"])
            (cue_rows if trace["cue_feature"] is not None else abstention_rows).add(row_id)
    starts = aggregate["starts"]
    require(len(b_rows) == aggregate["private_B_trace_rows"] ==
            starts * len(config["budgets_including_initial"]), "B trace count differs")
    require(len(cue_rows) == aggregate["B_cue_starts"] and
            len(abstention_rows) == aggregate["B_abstention_starts"] and
            len(cue_rows | abstention_rows) == starts, "B coverage differs")
    for budget in config["budgets_including_initial"]:
        require(dict(counts[str(budget)]) == aggregate["B_arms"][str(budget)],
                "B budget aggregate differs")
        for arm in config["comparator_arms"]:
            cells = paired[(arm, str(budget))]
            require(all(cells[name] == aggregate["paired_B_vs"][arm][str(budget)][name]
                        for name in ("both_success", "B_only", "comparator_only", "both_fail")),
                    "B/control paired cells differ")
    for row_id in cue_rows | abstention_rows:
        histories = [b_rows[(row_id, budget)]["history"]
                     for budget in config["budgets_including_initial"]]
        longest = histories[-1]
        require(all(h == longest[:len(h)] for h in histories),
                "B query order differs across budgets")
    interval = original_group_interval(primary_groups,
                                       config["bootstrap_seed"],
                                       config["bootstrap_replicates"])
    recorded = aggregate["all_start_B_minus_M"]
    require(all(abs(a-b) < 1e-15 for a,b in zip(interval["group_bootstrap_95"],
            recorded["group_bootstrap_95"])) and
            interval["groups"] == recorded["groups"] and
            abs(interval["interval_half_width"] - recorded["interval_half_width"]) < 1e-15,
            "B/M grouped interval differs")
    b5 = counts[str(config["primary_budget_including_initial"])]["successes"]
    m5 = sum(controls[(row_id, config["primary_budget_including_initial"], "M")]["success"]
             for row_id in cue_rows | abstention_rows)
    require(abs((b5 - m5) / starts - recorded["difference"]) < 1e-15 and
            aggregate["feasibility_gate_passed"] is False and
            aggregate["feasibility_gate_checks"]["reachable_headroom"] is False,
            "B/M point difference or gate differs")
    return {"verified_B_trace_rows": len(b_rows), "starts": starts,
            "groups": len(primary_groups), "B_cue_starts": len(cue_rows),
            "B_abstention_starts": len(abstention_rows),
            "B_at_five": b5, "M_at_five": m5,
            "bootstrap_95": interval["group_bootstrap_95"],
            "paired_controls_checked": list(config["comparator_arms"]),
            "held_out_outcomes_read": False}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("config", "aggregate", "b_traces", "step15_traces", "membership"):
        parser.add_argument("--" + name.replace("_", "-"), type=Path, required=True)
    args = parser.parse_args()
    result = verify(args.config, args.aggregate, args.b_traces,
                    args.step15_traces, args.membership)
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
