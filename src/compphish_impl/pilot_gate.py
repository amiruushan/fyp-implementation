"""Step 8 development pilot and prospective confirmation gate.

This module reads only Step 7 development traces and committed aggregates.
It does not load method-validation or final membership, features, or outcomes.
"""

from __future__ import annotations

import json
import hashlib
import random
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np

from .attack_development import run_development
from .attack_verification import verify_attack_traces
from .attacker_interface import make_plan, run_binary_search
from .cue_audit import ARMS, MODELS
from .provenance import sha256_file


class PilotError(ValueError):
    """A pilot input, gate, or paired analysis invariant failed."""


def _config(path: Path) -> dict:
    config = json.loads(path.read_text(encoding="utf-8"))
    required = {
        "schema_version": 1, "dataset": "CompPhish v4", "analysis_split": "development",
        "method_validation_access_allowed": False, "final_access_allowed": False,
        "primary_candidate": {
            "population": "all_initially_detected_phishing_starts", "arms": ["M", "V"],
            "endpoint": "paired_source_edit_flip_success_difference_points",
            "total_binary_queries_including_initial": 5,
            "clustering_unit": "connected_domain_template_group",
        },
        "group_bootstrap": {"replicates": 10000, "seed": 20261215,
                            "two_sided_percentile_level": 0.95},
        "prospective_positive_claim_gates": {
            "fresh_independently_sourced_cohort_required": True,
            "source_provenance_recorded_required": True,
            "minimum_reachable_headroom_points_at_primary_budget": 5.0,
            "minimum_detected_phishing_groups_per_detector": 200,
        },
        "same_archive_prior_final_exposed": True,
        "new_independently_sourced_cohort_available": False,
        "random_seed_sensitivity": {
            "seed_start": 20261214, "seed_count": 100,
            "budget_including_initial": 5,
            "policies": ["R_unrestricted", "R_distinct"],
        },
        "confirmation_freeze_allowed_if_any_gate_fails": False,
    }
    if config != required:
        raise PilotError("Unsupported Step 8 development pilot config")
    return config


def _cluster_interval(rows: list[dict], budgets: list[int], replicates: int,
                      seed: int) -> dict[str, dict]:
    grouped = defaultdict(list)
    for row in rows:
        grouped[row["group"]].append(row)
    groups = sorted(grouped)
    group_sizes = np.asarray([len(grouped[group]) for group in groups], dtype=np.int32)
    rng = np.random.default_rng(seed)
    draws = rng.integers(0, len(groups), size=(replicates, len(groups)), dtype=np.int32)
    denominators = group_sizes[draws].sum(axis=1)
    if np.any(denominators <= 0):
        raise PilotError("Empty bootstrap resample")
    intervals = {}
    for budget in budgets:
        group_differences = np.asarray([
            sum(int(row["arms"][budget]["M"]["success"]) -
                int(row["arms"][budget]["V"]["success"]) for row in grouped[group])
            for group in groups], dtype=np.int32)
        sampled = 100 * group_differences[draws].sum(axis=1) / denominators
        lower, upper = np.quantile(sampled, [0.025, 0.975])
        intervals[str(budget)] = {"cluster_bootstrap_95_points": [float(lower), float(upper)],
                                  "half_width_points": float((upper - lower) / 2),
                                  "group_count": len(groups)}
    return intervals


def _random_seed_sensitivity(state: dict, step07: dict, config: dict) -> dict:
    specification = config["random_seed_sensitivity"]
    budget = specification["budget_including_initial"]
    result = {}
    for name in MODELS:
        records = state[name]
        feature_success = {}
        for record in records:
            oracle = lambda candidate, outcomes=record["outcomes"]: outcomes[candidate]
            feature_success[record["serial"]] = {
                feature: run_binary_search(
                    make_plan("R_unrestricted", record["candidate_ids"], feature,
                              record["target_to_edit"]),
                    True, budget, oracle, record["prior"],
                ).success for feature in record["target_to_edit"]
            }
        seed_results = []
        for seed in range(specification["seed_start"],
                          specification["seed_start"] + specification["seed_count"]):
            counts = Counter()
            for record in records:
                features = list(record["target_to_edit"])
                M = record["M_cue_feature"]
                seeded = int(hashlib.sha256(f"{seed}:{name}:{record['serial']}".encode()).hexdigest()[:16], 16)
                unrestricted = random.Random(seeded).choice(features)
                distinct_choices = [feature for feature in features if feature != M] if M else features
                distinct = random.Random(seeded).choice(distinct_choices) if distinct_choices else None
                cues = {"R_unrestricted": unrestricted, "R_distinct": distinct}
                for arm, cue in cues.items():
                    counts[arm] += int(feature_success[record["serial"]][cue])
            seed_results.append({"seed": seed, **{arm: counts[arm] for arm in specification["policies"]}})
        for arm in specification["policies"]:
            if seed_results[0][arm] != step07["models"][name]["arms"][arm][str(budget)]["successes"]:
                raise PilotError("First repeated random seed does not replay Step 7")
        M_successes = step07["models"][name]["arms"]["M"][str(budget)]["successes"]
        result[name] = {
            "starts": len(records), "seed_count": len(seed_results),
            "seed_range_inclusive": [seed_results[0]["seed"], seed_results[-1]["seed"]],
            "policies": {arm: {
                "R_successes_min": min(item[arm] for item in seed_results),
                "R_successes_median": float(np.median([item[arm] for item in seed_results])),
                "R_successes_max": max(item[arm] for item in seed_results),
                "M_minus_R_points_min": min(100 * (M_successes - item[arm]) / len(records)
                                        for item in seed_results),
                "M_minus_R_points_median": float(np.median([
                    100 * (M_successes - item[arm]) / len(records) for item in seed_results])),
                "M_minus_R_points_max": max(100 * (M_successes - item[arm]) / len(records)
                                        for item in seed_results),
            } for arm in specification["policies"]},
            "per_seed_success_counts": seed_results,
        }
    return result


def analyze_pilot(config_path: Path, step03_path: Path, step06_path: Path,
                  step07_path: Path, traces_path: Path, step07_config_path: Path,
                  matrix_path: Path, registry_path: Path, step05_path: Path,
                  plans_path: Path, model_dir: Path, raw_dir: Path) -> dict:
    config = _config(config_path)
    step03 = json.loads(step03_path.read_text(encoding="utf-8"))
    step06 = json.loads(step06_path.read_text(encoding="utf-8"))
    step07 = json.loads(step07_path.read_text(encoding="utf-8"))
    if (not step03["audit_passed"] or step07["method_validation_evaluated"]
            or step07["final_evaluated"] or step06["method_validation_evaluated"]
            or step06["final_evaluated"] or sha256_file(traces_path) != step07["attack_traces_sha256"]
            or step07["input_sha256"]["step06_aggregate"] != sha256_file(step06_path)):
        raise PilotError("Input audit or Step 7 trace integrity failed")
    if (step03["mapping"]["row_source_field_present"] is not False
            or step03["mapping"]["row_timestamp_field_present"] is not False
            or step03["original_splits"]["development"]["rows"] != 2303):
        raise PilotError("CompPhish source or split characterization changed")
    traces = [json.loads(line) for line in traces_path.open(encoding="utf-8")]
    verification = verify_attack_traces(step07, traces)
    replay, _, evaluator_state = run_development(
        step07_config_path, matrix_path, registry_path, step05_path, step06_path,
        plans_path, model_dir, raw_dir, collect_evaluator_state=True)
    if any(replay[key] != step07[key] for key in replay):
        raise PilotError("Step 7 source and model replay differs from public aggregate")
    random_sensitivity = _random_seed_sensitivity(evaluator_state, step07, config)
    by_model_serial = defaultdict(lambda: {"arms": defaultdict(dict)})
    for trace in traces:
        row = by_model_serial[(trace["model"], trace["serial"])]
        if row.get("group", trace["group"]) != trace["group"]:
            raise PilotError("Group differs across paired traces")
        row["group"] = trace["group"]
        row["arms"][trace["budget"]][trace["arm"]] = {
            "success": trace["success"], "queries": trace["queries"]}
        if trace["arm"] == "M":
            row["M_has_cue"] = trace["cue_feature"] is not None
        if trace["budget"] == 20 and trace["arm"] == "V":
            row["reachable"] = trace["success"]
    budgets = step07["budgets_including_initial"]
    primary = config["primary_candidate"]["total_binary_queries_including_initial"]
    result_models = {}
    for model_index, name in enumerate(MODELS):
        rows = [row for (model, _), row in by_model_serial.items() if model == name]
        if len(rows) != step07["models"][name]["starts"]:
            raise PilotError("Start denominator changed")
        if any(set(row["arms"]) != set(budgets) or any(set(row["arms"][budget]) != set(ARMS)
               for budget in budgets) for row in rows):
            raise PilotError("Incomplete paired budget curve")
        group_count = len({row["group"] for row in rows})
        cue_rows = [row for row in rows if row["M_has_cue"]]
        reachable = sum(row["reachable"] for row in rows)
        v_primary = sum(row["arms"][primary]["V"]["success"] for row in rows)
        m_primary = sum(row["arms"][primary]["M"]["success"] for row in rows)
        headroom = 100 * (reachable - v_primary) / len(rows)
        if reachable < v_primary or any(row["arms"][primary]["V"]["success"] and not row["reachable"] for row in rows):
            raise PilotError("Full-grammar reachable result does not contain five-query V success")
        intervals = _cluster_interval(rows, budgets,
            config["group_bootstrap"]["replicates"],
            config["group_bootstrap"]["seed"] + model_index)
        budget_curve = {}
        for budget in budgets:
            v = sum(row["arms"][budget]["V"]["success"] for row in rows)
            m = sum(row["arms"][budget]["M"]["success"] for row in rows)
            m_only = sum(row["arms"][budget]["M"]["success"] and
                         not row["arms"][budget]["V"]["success"] for row in rows)
            v_only = sum(row["arms"][budget]["V"]["success"] and
                         not row["arms"][budget]["M"]["success"] for row in rows)
            source = step07["models"][name]["paired_vs_V"]["M"][str(budget)]
            if (m_only, v_only) != (source["arm_only"], source["v_only"]):
                raise PilotError("Step 7 paired counts changed")
            budget_curve[str(budget)] = {
                "V_successes": v, "M_successes": m,
                "M_minus_V_points": 100 * (m - v) / len(rows),
                "M_only": m_only, "V_only": v_only,
                **intervals[str(budget)],
            }
        result_models[name] = {
            "starts": len(rows), "groups": group_count,
            "M_cue_covered_starts": len(cue_rows),
            "M_cue_covered_groups": len({row["group"] for row in cue_rows}),
            "full_grammar_reachable": reachable,
            "V_primary_successes": v_primary, "M_primary_successes": m_primary,
            "reachable_headroom_over_V_primary_starts": reachable - v_primary,
            "reachable_headroom_over_V_primary_points": headroom,
            "detected_group_count_gate_passed": group_count >= config["prospective_positive_claim_gates"]["minimum_detected_phishing_groups_per_detector"],
            "positive_claim_headroom_gate_passed": headroom >= config["prospective_positive_claim_gates"]["minimum_reachable_headroom_points_at_primary_budget"],
            "budget_curve": budget_curve,
        }
    source_gate = (config["new_independently_sourced_cohort_available"] and
                   step03["mapping"]["row_source_field_present"])
    overall_go = bool(source_gate and all(model["positive_claim_headroom_gate_passed"]
                                         and model["detected_group_count_gate_passed"]
                                         for model in result_models.values()))
    if overall_go or config["confirmation_freeze_allowed_if_any_gate_fails"]:
        raise PilotError("Unexpected confirmation gate state: pilot must not open held-out outcomes")
    return {
        "schema_version": 1, "dataset": "CompPhish v4",
        "scope": "development-only paired pilot; no new final cohort or confirmatory freeze",
        "input_sha256": {"config": sha256_file(config_path), "step03_aggregate": sha256_file(step03_path),
                         "step06_aggregate": sha256_file(step06_path),
                         "step07_aggregate": sha256_file(step07_path),
                         "step07_local_traces": sha256_file(traces_path),
                         "step07_config": sha256_file(step07_config_path),
                         "matrix": sha256_file(matrix_path), "registry": sha256_file(registry_path),
                         "step05_aggregate": sha256_file(step05_path),
                         "step06_plans": sha256_file(plans_path),
                         "raw_html_zip": sha256_file(raw_dir / "All_HTML.zip")},
        "primary_candidate": config["primary_candidate"],
        "group_bootstrap": config["group_bootstrap"],
        "models": result_models,
        "random_seed_sensitivity": random_sensitivity,
        "trace_verification": verification,
        "gates": {
            "fresh_independently_sourced_cohort": False,
            "same_archive_prior_final_exposed": config["same_archive_prior_final_exposed"],
            "source_provenance_recorded": step03["mapping"]["row_source_field_present"],
            "group_count_passed_all_models_on_development": all(model["detected_group_count_gate_passed"] for model in result_models.values()),
            "headroom_passed_all_models_on_development": all(model["positive_claim_headroom_gate_passed"] for model in result_models.values()),
            "repeated_random_seeds_completed": True,
            "positive_claim_confirmation_go": overall_go,
            "new_method_validation_opened": False,
            "new_final_opened": False,
        },
        "confirmation_freeze_status": "deferred_no_go",
    }
