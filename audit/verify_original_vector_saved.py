"""Read-only replay of hash-bound, saved Step 11 five-query observations.

This module never loads a model or the URL/HTML feature matrix. It does not run
the Step 11 evaluator or infer missing random-cue paired rows. Its JSON output
contains only aggregate counts, intervals, and input digests.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def require(ok: bool, description: str) -> None:
    if not ok:
        raise ValueError(description)


def rows(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as stream:
        return list(csv.DictReader(stream))


def grouped_interval(grouped: dict[str, list[int]], seed: int,
                     replicates: int) -> list[float]:
    """Match the historical sorted-group, multiplicity, NumPy-quantile recipe."""
    names = sorted(grouped)
    require(bool(names), "No connected groups")
    sums = np.array([sum(grouped[name]) for name in names])
    sizes = np.array([len(grouped[name]) for name in names])
    rng = np.random.default_rng(seed)
    indices = rng.integers(0, len(names), size=(replicates, len(names)))
    draws = sums[indices].sum(axis=1) / sizes[indices].sum(axis=1)
    return [float(x) for x in np.quantile(draws, [0.0125, 0.9875])]


def binary(value: str, field: str) -> int:
    require(value in ("0", "1"), f"Invalid {field} value")
    return int(value)


def verify(poc_root: Path) -> dict:
    root = poc_root.resolve()
    rel = {
        "protocol": "configs/experiment_protocol_v3.json",
        "freeze": "data/manifests/compphish_v4_final_freeze.json",
        "result": "data/manifests/compphish_v4_final_results.json",
        "split": "data/manifests/compphish_v4_splits.csv",
    }
    paths = {key: root / name for key, name in rel.items()}
    require(all(path.is_file() for path in paths.values()), "Missing historical input")
    protocol = json.loads(paths["protocol"].read_text())
    freeze = json.loads(paths["freeze"].read_text())
    result = json.loads(paths["result"].read_text())
    require(result["freeze_manifest_sha256"] == digest(paths["freeze"]),
            "Result/freeze digest mismatch")
    for name, item in freeze["artifacts"].items():
        path = (root / item["path"]).resolve()
        require(path.is_relative_to(root) and path.is_file(),
                f"Missing or out-of-root frozen artifact: {name}")
        require(digest(path) == item["sha256"],
                f"Frozen artifact digest mismatch: {name}")
    require(digest(paths["protocol"]) == freeze["artifacts"]["protocol_v3"]["sha256"],
            "Protocol digest mismatch")
    log_path = (root / result["local_selected_log_path"]).resolve()
    require(log_path.is_relative_to(root) and log_path.is_file(),
            "Missing or out-of-root selected log")
    require(digest(log_path) == result["local_selected_log_sha256"],
            "Selected log digest mismatch")
    split_hash = freeze["artifacts"]["splits"]["sha256"]
    require(digest(paths["split"]) == split_hash, "Split digest mismatch")
    require(protocol["bootstrap"]["unit"] == "connected_group", "Unexpected bootstrap unit")
    require(protocol["bootstrap"]["replicates"] == 10000, "Unexpected bootstrap draws")
    require(protocol["confirmatory_budget"] == {"changed_coordinates": 1,
                                                   "total_binary_queries": 5},
            "Unexpected primary budget")

    membership = {}
    partitions: dict[str, set[str]] = defaultdict(set)
    for row in rows(paths["split"]):
        serial = row["serial_number"]
        require(serial not in membership, "Duplicate split serial")
        membership[serial] = row
        if row["included_primary"] == "1":
            partitions[row["split"]].add(row["group_id"])
    for a, a_groups in partitions.items():
        for b, b_groups in partitions.items():
            if a < b:
                require(not a_groups.intersection(b_groups),
                        "Connected group crosses original partitions")

    observed = rows(log_path)
    by_model: dict[str, list[dict[str, str]]] = defaultdict(list)
    seen = set()
    for row in observed:
        key = (row["model"], row["serial_number"])
        require(key not in seen, "Duplicate model/start row")
        seen.add(key)
        source = membership.get(row["serial_number"])
        require(source is not None and source["split"] == "final"
                and source["label"] == "1" and source["included_primary"] == "1",
                "Selected start outside primary final phishing partition")
        require(source["group_id"] == row["group_id"], "Group ID mismatch")
        for arm in ("V", "S", "M_family", "M_global"):
            success = row[f"{arm}_success"]
            queries = row[f"{arm}_queries"]
            require((success == "") == (queries == ""), "Partial arm outcome")
            if success:
                binary(success, f"{arm}_success")
                require(1 <= int(queries) <= 5, "Query count outside five-query cap")
        require(row["V_success"] != "" and row["S_success"] != "",
                "Missing mandatory arm")
        by_model[row["model"]].append(row)
    require(set(by_model) == set(result["models"]), "Model set mismatch")

    output = {"scope": "original_step11_saved_five_query_observations_only",
              "input_sha256": {**{k: digest(v) for k, v in paths.items()},
                               "selected_log": digest(log_path)},
              "environment": {"numpy": np.__version__}, "models": {}}
    for model, history in by_model.items():
        published = result["models"][model]
        matched = [r for r in history if r["M_family_success"] != ""]
        require(len(history) == published["initially_detected_phishing"],
                "Detected-start count mismatch")
        require(len(matched) == published["matched_rows"], "Matched-row count mismatch")
        require(len({r["group_id"] for r in matched}) == published["matched_groups"],
                "Matched-group count mismatch")
        require(all(r["M_family_feature"] and r["M_family_feature"] != r["S_feature"]
                    for r in matched), "Matched cue identity absent or equal")
        four = Counter((binary(r["M_family_success"], "M"),
                        binary(r["S_success"], "S")) for r in matched)
        delta = (four[(1, 0)] - four[(0, 1)]) / len(matched)
        groups: dict[str, list[int]] = defaultdict(list)
        for r in matched:
            groups[r["group_id"]].append(int(r["M_family_success"]) - int(r["S_success"]))
        seed = protocol["bootstrap"]["seed"] + (model != "logistic_regression")
        ci = grouped_interval(groups, seed, protocol["bootstrap"]["replicates"])
        require(abs(delta - published["paired_M_family_minus_S"]) < 1e-12,
                "Paired difference mismatch")
        require(all(abs(a - b) < 1e-12 for a, b in
                    zip(ci, published["paired_group_bootstrap_97_5"])),
                "Original grouped interval mismatch")
        for arm in ("V", "S", "M_family"):
            rate = sum(int(r[f"{arm}_success"]) for r in matched) / len(matched)
            require(abs(rate - published["matched_rates"][arm]) < 1e-12,
                    f"Matched {arm} rate mismatch")
        require(four[(1, 0)] == published["matched_discordance"]["1"]
                and four[(0, 1)] == published["matched_discordance"]["-1"],
                "Discordance mismatch")
        output["models"][model] = {
            "detected_starts": len(history), "matched_rows": len(matched),
            "matched_groups": len(groups), "coverage": len(matched) / len(history),
            "paired_cells_M_S": {"both": four[(1, 1)], "M_only": four[(1, 0)],
                                 "S_only": four[(0, 1)], "neither": four[(0, 0)]},
            "difference_points": 100 * delta,
            "group_bootstrap_97_5_points": [100 * x for x in ci],
            "bootstrap_seed": seed,
            "observed_query_range": [min(int(r[f"{arm}_queries"]) for r in history
                                         for arm in ("V", "S")),
                                     max(int(r[f"{arm}_queries"]) for r in history
                                         for arm in ("V", "S"))],
        }
    return output


def verify_random_aggregate(poc_root: Path) -> dict:
    """Check historical M-R hash bindings and arithmetic, without row replay."""
    root = poc_root.resolve()
    paths = {
        "protocol": root / "configs/random_cue_evaluation_frozen_v2.json",
        "freeze": root / "data/manifests/compphish_v4_random_cue_freeze.json",
        "result": root / "data/manifests/compphish_v4_random_cue_final_results.json",
        "split": root / "data/manifests/compphish_v4_random_cue_splits.csv",
        "original_split": root / "data/manifests/compphish_v4_splits.csv",
        "runner": root / "scripts/run_random_cue_final_evaluation.py",
    }
    require(all(path.is_file() for path in paths.values()), "Missing M-R historical input")
    cfg = json.loads(paths["protocol"].read_text())
    freeze = json.loads(paths["freeze"].read_text())
    result = json.loads(paths["result"].read_text())
    for name, expected in [
        ("protocol", freeze["protocol_sha256"]),
        ("split", freeze["split_sha256"]),
        ("original_split", freeze["original_split_sha256"]),
        ("runner", freeze["final_evaluator_sha256"]),
        ("freeze", result["freeze_manifest_sha256"]),
    ]:
        require(digest(paths[name]) == expected, f"M-R {name} digest mismatch")
    require(result["protocol_sha256"] == digest(paths["protocol"])
            and result["split_sha256"] == digest(paths["split"]),
            "M-R result input binding mismatch")
    for name, item in freeze["models"].items():
        model = (root / item["model_path"]).resolve()
        require(model.is_relative_to(root) and model.is_file()
                and digest(model) == item["model_sha256"],
                f"M-R model digest mismatch: {name}")
    original = {r["serial_number"]: r for r in rows(paths["original_split"])}
    partitions: dict[str, set[str]] = defaultdict(set)
    totals = Counter()
    for row in rows(paths["split"]):
        source = original.get(row["serial_number"])
        require(source is not None and source["group_id"] == row["group_id"],
                "M-R split/original mismatch")
        if row["new_split"] == "test":
            require(source["split"] == "train", "M-R test exposed to old final")
        partitions[row["new_split"]].add(row["group_id"])
        totals[row["new_split"]] += 1
    for a, a_groups in partitions.items():
        for b, b_groups in partitions.items():
            if a < b:
                require(not a_groups.intersection(b_groups),
                        "M-R group crosses new partitions")
    require(totals["test"] == result["test_rows"]
            and len(partitions["test"]) == result["test_groups"],
            "M-R test split totals mismatch")
    require(cfg["primary"]["contrast"] == "M-R"
            and cfg["primary"]["budget"] == {"changed_coordinates": 1,
                                               "total_binary_queries": 5},
            "M-R protocol differs")
    output = {"scope": "original_random_cue_aggregate_only_no_paired_rows",
              "input_sha256": {name: digest(path) for name, path in paths.items()},
              "test_rows_from_split": totals["test"],
              "test_groups_from_split": len(partitions["test"]), "models": {}}
    for name, model in result["models"].items():
        contrast = model["paired_differences_at_5"]["M-R"]
        matched = model["matched_rows"]
        arithmetic = (contrast["discordant_positive"]
                      - contrast["discordant_negative"]) / matched
        require(abs(arithmetic - contrast["difference"]) < 1e-12,
                "M-R aggregate discordance arithmetic mismatch")
        interval = contrast["interval_97_5"]
        output["models"][name] = {
            "reported_matched_rows": matched,
            "reported_matched_groups": model["matched_groups"],
            "reported_coverage": model["coverage"],
            "discordance_arithmetic_points": 100 * arithmetic,
            "reported_interval_points": [100 * x for x in interval],
            "reported_interval_half_width_points": 50 * (interval[1] - interval[0]),
            "group_count_gate_200": "FAIL" if model["matched_groups"] < 200 else "PASS",
            "precision_gate_8_points": "FAIL" if 50 * (interval[1] - interval[0]) > 8
            else "PASS",
        }
    return output


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--poc-root", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    result = {"step11_saved_observation_replay": verify(args.poc_root),
              "random_cue_aggregate_check": verify_random_aggregate(args.poc_root)}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print("Replayed Step 11 saved observations; checked M-R aggregate arithmetic")


if __name__ == "__main__":
    main()
