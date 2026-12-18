"""Read-only replay of the saved Step 15 development observations.

This program never loads a detector or raw source archive. Its output contains
counts and hashes only. It deliberately has no held-out outcome input.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def digest(path: Path) -> str:
    sha = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            sha.update(block)
    return sha.hexdigest()


def records(path: Path):
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            yield json.loads(line)


def original_group_interval(group_rows: dict[str, list[int]], seed: int,
                            draws: int) -> dict:
    """Replay Step 15's insertion-ordered, row-weighted NumPy percentile CI."""
    matrix = np.asarray(list(group_rows.values()), dtype=np.int64)
    require(len(matrix) > 0, "No bootstrap groups")
    rng = np.random.default_rng(seed)
    estimates = []
    for _ in range(draws):
        selected = rng.integers(0, len(matrix), size=len(matrix))
        rows, difference = matrix[selected].sum(axis=0)
        estimates.append(difference / rows)
    lower, upper = [float(v) for v in np.quantile(estimates, [.025, .975])]
    return {"group_bootstrap_95": [lower, upper],
            "interval_half_width": (upper - lower) / 2,
            "groups": len(matrix), "replicates": draws}


def audit(config_path: Path, aggregate_path: Path, step13_path: Path,
          step14_path: Path, membership_path: Path, scores_path: Path,
          trace_path: Path, run_manifest_path: Path) -> dict:
    cfg = json.loads(config_path.read_text())
    agg = json.loads(aggregate_path.read_text())
    cohort = json.loads(step13_path.read_text())
    training = json.loads(step14_path.read_text())
    run = json.loads(run_manifest_path.read_text())
    hashes = {"config": digest(config_path), "step13_aggregate": digest(step13_path),
              "step14_aggregate": digest(step14_path),
              "step13_private_membership": digest(membership_path),
              "step14_private_development_scores": digest(scores_path),
              "step15_aggregate": digest(aggregate_path),
              "step15_private_traces": digest(trace_path),
              "step15_run_manifest": digest(run_manifest_path)}
    require(hashes["config"] == agg["input_sha256"]["config"], "Config hash mismatch")
    require(hashes["step14_aggregate"] == cfg["step14_aggregate_sha256"] ==
            agg["input_sha256"]["step14_aggregate"], "Step 14 hash mismatch")
    require(hashes["step13_private_membership"] == cohort["private_membership_sha256"],
            "Membership hash mismatch")
    require(hashes["step14_private_development_scores"] ==
            training["private_development_scores_sha256"] ==
            agg["input_sha256"]["private_development_scores"], "Score cache hash mismatch")
    require(hashes["step15_private_traces"] == agg["private_attack_traces_sha256"] ==
            run["private_attack_traces_sha256"], "Trace hash mismatch")
    require(hashes["step15_aggregate"] == run["aggregate_sha256"], "Run aggregate hash mismatch")
    require(run["code"]["dirty"] is False and run["stage"] ==
            "phish360_development_source_attacks", "Run provenance differs")
    require(cfg["attack_split"] == "development" and
            cfg["held_out_attack_access_allowed"] is False and
            agg["held_out_rows_scored"] == 0 and
            agg["held_out_attack_outcomes_opened"] is False and
            training["held_out_rows_scored"] == 0, "Held-out declaration differs")

    members = {}
    partition_groups = defaultdict(set)
    partition_rows = defaultdict(Counter)
    group_partitions = defaultdict(set)
    for row in records(membership_path):
        row_id, group, partition, label = (row[k] for k in
                                            ("row_id", "group_id", "partition", "label"))
        require(row_id not in members, "Duplicate membership row")
        members[row_id] = (group, partition, label)
        partition_groups[partition].add(group)
        group_partitions[group].add(partition)
        partition_rows[partition][label] += 1
    require(all(len(value) == 1 for value in group_partitions.values()),
            "Connected group crosses partitions")
    require({p: dict(v) for p, v in partition_rows.items()} == cohort["partition_rows"],
            "Membership partition counts differ")
    require(all(len(partition_groups[p]) == n for p, n in
                cohort["partition_groups"].items()), "Partition group counts differ")

    detected = defaultdict(set)
    false_positives = Counter()
    score_rows = 0
    seen_scores = set()
    for row in records(scores_path):
        score_rows += 1
        row_id = row["row_id"]
        require(row_id not in seen_scores, "Duplicate saved development score row")
        seen_scores.add(row_id)
        require(row_id in members and members[row_id] ==
                (row["group_id"], "development",
                 {0: "legit", 1: "phish"}.get(row["label"])),
                "Score row differs from development membership")
        for model, value in row["scores"].items():
            threshold = training["models"][model]["development"]["threshold"]
            if value >= threshold:
                if row["label"] == 1:
                    detected[model].add(row_id)
                else:
                    false_positives[model] += 1
    require(score_rows == training["development"]["rows"], "Score row count differs")
    require(seen_scores == {row_id for row_id, (_, partition, _) in members.items()
                            if partition == "development"},
            "Development score population is incomplete")

    arms = set(cfg["arms"])
    budgets = set(cfg["budgets_including_initial"])
    pairs = defaultdict(dict)
    arm_counts = defaultdict(Counter)
    candidate_verdicts = {}
    rows = 0
    for trace in records(trace_path):
        rows += 1
        model, row_id, arm, budget = (trace[k] for k in ("model", "row_id", "arm", "budget"))
        require(model in agg["models"] and arm in arms and budget in budgets,
                "Unknown trace model, arm, or budget")
        require(row_id in detected[model] and
                trace["group_id"] == members[row_id][0],
                "Trace start differs from saved detected development population")
        candidates, history = trace["candidate_ids"], trace["history"]
        require(len(candidates) == len(set(candidates)) == trace["candidate_count"],
                "Candidate count or uniqueness differs")
        require(trace["queries"] == len(history) + 1 and
                1 <= trace["queries"] <= budget and
                len({item["edit"] for item in history}) == len(history) and
                all(item["edit"] in candidates and type(item["verdict"]) is bool
                    for item in history) and
                all(item["verdict"] is True for item in history[:-1]),
                "Binary query history differs")
        success = bool(history) and history[-1]["verdict"] is False
        for item in history:
            candidate_key = (model, row_id, item["edit"])
            if candidate_key in candidate_verdicts:
                require(candidate_verdicts[candidate_key] is item["verdict"],
                        "Saved verdict differs for the same candidate")
            else:
                candidate_verdicts[candidate_key] = item["verdict"]
        stop = ("flipped_negative" if success else
                "candidate_exhausted" if len(history) == len(candidates)
                and trace["queries"] < budget else "budget_exhausted")
        require(trace["success"] is success and trace["stop_reason"] == stop,
                "Outcome or stopping rule differs")
        key = (model, row_id, budget)
        require(arm not in pairs[key], "Duplicate trace arm")
        pairs[key][arm] = trace
        count = arm_counts[(model, arm, budget)]
        count["starts"] += 1
        count["successes"] += int(success)
        count["queries_total"] += trace["queries"]
        count[f"stop_{stop}"] += 1
    require(rows == agg["row_trace_count"], "Trace count differs")

    for model, row_id in ((model, row_id) for model, ids in detected.items()
                          for row_id in ids):
        for arm in arms:
            require(all((model, row_id, budget) in pairs and
                        arm in pairs[(model, row_id, budget)] for budget in budgets),
                    "Missing paired start or budget")
            histories = [pairs[(model, row_id, budget)][arm]["history"]
                         for budget in sorted(budgets)]
            longest = histories[-1]
            require(all(history == longest[:len(history)] for history in histories),
                    "Queries disagree across budgets for one saved start and arm")

    four_cells = defaultdict(Counter)
    cue_counts = Counter()
    source_ineligible = Counter()
    primary_groups = defaultdict(dict)
    primary_budget = cfg["primary_budget_including_initial"]
    for (model, row_id, budget), pair in pairs.items():
        require(set(pair) == arms and
                len({tuple(t["candidate_ids"]) for t in pair.values()}) == 1,
                "Paired arms or candidates differ")
        v = pair["V"]["success"]
        for arm in arms - {"V"}:
            a = pair[arm]["success"]
            cell = "both_success" if a and v else "arm_only" if a else "v_only" if v else "both_fail"
            four_cells[(model, arm, budget)][cell] += 1
        if pair["M"]["cue_feature"] is None:
            require(pair["M"]["history"] == pair["V"]["history"],
                    "No-cue fallback history differs")
        if budget == primary_budget:
            cue_counts[(model, pair["M"]["cue_feature"] is not None)] += 1
            source_ineligible[model] += not pair["V"]["candidate_ids"]
            group = members[row_id][0]
            slot = primary_groups[model].setdefault(group, [0, 0])
            slot[0] += 1
            slot[1] += int(pair["M"]["success"]) - int(v)

    results = {}
    for model, summary in agg["models"].items():
        starts = len(detected[model])
        require(starts == summary["starts"] ==
                training["models"][model]["development"]["true_positives"],
                "Detected-start denominator differs")
        require(false_positives[model] ==
                training["models"][model]["development"]["false_positives"],
                "Development false positives differ")
        for arm in arms:
            for budget in budgets:
                actual = dict(arm_counts[(model, arm, budget)])
                require(actual == summary["arms"][arm][str(budget)],
                        "Arm budget totals differ")
                if arm != "V":
                    expected = summary["paired_vs_V"][arm][str(budget)]
                    cells = four_cells[(model, arm, budget)]
                    require(all(cells[k] == expected[k] for k in
                                ("both_success", "arm_only", "v_only", "both_fail")) and
                            len(pairs) > 0 and
                            abs(expected["difference_points"] -
                                100 * (cells["arm_only"] - cells["v_only"]) / starts) < 1e-12,
                            "Paired four-cell result differs")
        covered = cue_counts[(model, True)]
        fallback = cue_counts[(model, False)]
        require((covered == summary["cue_coverage"]["M_with_cue"] and
                 fallback == summary["cue_coverage"]["M_no_cue_fallback"] and
                 source_ineligible[model] == summary["cue_coverage"]["source_ineligible"] and
                 covered + fallback == starts), "Cue coverage differs")
        interval = original_group_interval(primary_groups[model],
                                           cfg["bootstrap_seed"],
                                           cfg["bootstrap_replicates"])
        expected_interval = summary["primary_M_minus_V"]
        require(all(abs(a - b) < 1e-15 for a, b in zip(
                interval["group_bootstrap_95"], expected_interval["group_bootstrap_95"])) and
                interval["groups"] == expected_interval["groups"] and
                interval["replicates"] == expected_interval["replicates"] and
                abs(interval["interval_half_width"] -
                    expected_interval["interval_half_width"]) < 1e-15,
                "Original grouped percentile interval differs")
        reachable = arm_counts[(model, "V", max(budgets))]["successes"]
        require(reachable == summary["reachable_any_candidate_successes"] and
                arm_counts[(model, "V", max(budgets))]["stop_budget_exhausted"] == 0,
                "Reachability differs or final budget leaves candidates untried")
        v5 = arm_counts[(model, "V", primary_budget)]["successes"]
        m5 = arm_counts[(model, "M", primary_budget)]["successes"]
        headroom = (reachable - v5) / starts
        gate = cfg["primary_gate"]
        checks = {"detected_groups": len(primary_groups[model]) >= gate["minimum_detected_development_groups"],
                  "M_cue_coverage": covered / starts >= gate["minimum_model_cue_coverage"],
                  "reachable_headroom": headroom >= gate["minimum_reachable_headroom_over_V_at_five_queries"],
                  "interval_precision": interval["interval_half_width"] <=
                  gate["maximum_M_minus_V_interval_half_width"]}
        require(checks == summary["primary_gate_checks"] and
                all(checks.values()) == summary["primary_gate_passed"] and
                abs(headroom - summary["reachable_headroom_over_V_at_five_queries"]) < 1e-15 and
                abs((m5-v5)/starts - expected_interval["difference"]) < 1e-15,
                "Gate or effect calculation differs")
        results[model] = {"starts": starts, "groups": len(primary_groups[model]),
                          "development_false_positives": false_positives[model],
                          "M_with_cue": covered, "M_fallback": fallback,
                          "source_ineligible": source_ineligible[model],
                          "V_at_five": v5, "M_at_five": m5,
                          "reachable": reachable, "headroom_points": 100 * headroom,
                          "paired_M_vs_V_at_five": {key: four_cells[(model, "M", primary_budget)][key]
                                                    for key in ("both_success", "arm_only",
                                                                "v_only", "both_fail")},
                          "bootstrap_95_points": [100 * x for x in interval["group_bootstrap_95"]],
                          "gate_checks": checks, "gate_passed": all(checks.values())}
    require(results[cfg["primary_model"]]["gate_passed"] ==
            agg["primary_development_gate_passed"], "Primary gate decision differs")
    return {"scope": "read-only replay of saved development observations",
            "held_out_attack_outcomes_read": False,
            "input_sha256": hashes, "private_trace_rows": rows,
            "paired_model_start_budget_sets": len(pairs),
            "partition_group_disjoint": True,
            "bootstrap": {"unit": "connected group", "seed": cfg["bootstrap_seed"],
                          "draws": cfg["bootstrap_replicates"],
                          "multiplicity": "sample G groups with replacement; retain all paired rows each draw",
                          "percentile": "numpy.quantile 0.025 and 0.975, linear default"},
            "models": results}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("config", "aggregate", "step13", "step14", "membership",
                 "scores", "traces", "run_manifest"):
        parser.add_argument("--" + name.replace("_", "-"), required=True, type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    result = audit(args.config, args.aggregate, args.step13, args.step14,
                   args.membership, args.scores, args.traces, args.run_manifest)
    rendered = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")


if __name__ == "__main__":
    main()
