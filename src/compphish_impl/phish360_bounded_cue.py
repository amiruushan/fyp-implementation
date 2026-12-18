"""Exploratory bounded factual-cue policy on Step 15 development sources only."""

from __future__ import annotations

import argparse
import json
import math
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter

import numpy as np

from .attack_development import _context, fit_binary_prior
from .attacker_interface import make_plan, run_binary_search
from .cue_audit import TARGETS, _fact, _model_inputs
from .phish360_dev_attacks import _load_config as load_step15_config
from .phish360_dev_attacks import _paired_interval, run_phish360_development_attacks
from .phish360_representation_bridge import _trace_sha
from .provenance import environment, revision, sha256_file


class BoundedCueError(ValueError):
    """A protected input or new policy invariant failed."""


def load_config(path: Path) -> dict:
    config = json.loads(path.read_text(encoding="utf-8"))
    expected = {
        "schema_version": 1, "dataset": "Phish360",
        "analysis_split": "development", "held_out_access_allowed": False,
        "status": "exploratory_development_only_after_step15_and_step17",
        "step14_aggregate_sha256": "42274920474a203b87f1009b6ee2f4ae85531054e1193d474a9d98cde08421d2",
        "step15_aggregate_sha256": "bcde03fe441d5124f7eaeb2876d57c1978a1868731270ab428e129f83b6e981b",
        "step15_config_sha256": "531c0155b8bbfc6484377834cc1ed6f662bfea1c18dd72bfe33442a1e7fa6dab",
        "step15_private_trace_sha256": "ab0c1b53bf94c9a0e3e3389782ff73cf49f8a9e1ef76e513f74bc71dc43141c7",
        "model": "url_char_numeric", "policy_name": "B",
        "policy_objective": "minimize_train_binary_first_edit_wilson_upper_bound",
        "risk_proxy": "source_edit_binary_flip_frequency_not_safety_or_human_utility",
        "risk_upper_bound_one_sided_z": 1.645, "minimum_context_support": 20,
        "maximum_acceptable_risk_upper_bound": 0.2,
        "fallback": "abstain_and_use_V_order", "policy_score_calls": 0,
        "candidate_grammar": "exact_step15_source_candidates",
        "comparator_arms": ["V", "F", "R", "M"],
        "budgets_including_initial": [2, 3, 5, 10, 20],
        "primary_budget_including_initial": 5,
        "bootstrap_seed": 20261218, "bootstrap_replicates": 1000,
        "feasibility_gates": {
            "minimum_detected_development_groups": 200,
            "minimum_policy_cue_coverage": 0.5,
            "minimum_reachable_headroom_over_V_at_five_queries": 0.05,
            "maximum_B_minus_M_interval_half_width": 0.08,
        },
    }
    if config != expected:
        raise BoundedCueError("Unsupported bounded-cue development config")
    return config


def wilson_upper(flips: int, support: int, z: float) -> float:
    if not 0 <= flips <= support or support < 1 or z <= 0:
        raise BoundedCueError("Invalid training risk observations")
    p = flips / support
    denominator = 1 + z * z / support
    center = p + z * z / (2 * support)
    radius = z * math.sqrt(p * (1 - p) / support + z * z / (4 * support * support))
    return (center + radius) / denominator


def choose_cue(feasible: tuple[str, ...], target_to_edit: dict[str, str],
               profiles: list[dict], context: tuple[int, int, int],
               config: dict) -> dict:
    """Minimize a train-only upper bound; abstain when support/risk fails."""
    choices = []
    conditional = [profile for profile in profiles if profile["context"] == context]
    for feature in feasible:
        if feature not in TARGETS or feature not in target_to_edit:
            raise BoundedCueError("Nonfactual or uneditable feature offered")
        edit = target_to_edit[feature]
        matched = [profile for profile in conditional if edit in profile["outcomes"]]
        if len(matched) < config["minimum_context_support"]:
            matched = [profile for profile in profiles if edit in profile["outcomes"]]
        if len(matched) < config["minimum_context_support"]:
            continue
        flips = sum(profile["outcomes"][edit] is False for profile in matched)
        upper = wilson_upper(flips, len(matched), config["risk_upper_bound_one_sided_z"])
        choices.append((upper, list(TARGETS).index(feature), feature, edit,
                        len(matched), flips))
    if not choices:
        return {"feature": None, "edit": None, "support": 0,
                "training_flips": 0, "risk_upper": None, "reason": "insufficient_support"}
    upper, _, feature, edit, support, flips = min(choices)
    if upper > config["maximum_acceptable_risk_upper_bound"]:
        return {"feature": None, "edit": None, "support": support,
                "training_flips": flips, "risk_upper": upper, "reason": "risk_bound"}
    return {"feature": feature, "edit": edit, "support": support,
            "training_flips": flips, "risk_upper": upper, "reason": "disclose"}


def _cells(a: bool, b: bool) -> str:
    return "both_success" if a and b else "B_only" if a else "comparator_only" if b else "both_fail"


def run_development(config_path: Path, step15_config_path: Path,
                    step14_path: Path, step15_path: Path, step15_trace_path: Path,
                    registry_path: Path, feature_path: Path, score_path: Path,
                    model_dir: Path, phish_path: Path) -> tuple[dict, list[dict]]:
    cfg = load_config(config_path)
    for label, path in (("step14_aggregate", step14_path),
                        ("step15_aggregate", step15_path),
                        ("step15_config", step15_config_path),
                        ("step15_private_trace", step15_trace_path)):
        if sha256_file(path) != cfg[f"{label}_sha256"]:
            raise BoundedCueError("Pinned Step 14/15 input hash changed")
    old_cfg = load_step15_config(step15_config_path)
    if (old_cfg["attack_split"] != "development" or
            old_cfg["held_out_attack_access_allowed"] is not False or
            old_cfg["candidate_grammar"] != json.loads(step15_path.read_text())["candidate_grammar"] or
            old_cfg["budgets_including_initial"] != cfg["budgets_including_initial"]):
        raise BoundedCueError("Step 15 protocol differs")
    published = json.loads(step15_path.read_text(encoding="utf-8"))
    if published["primary_development_gate_passed"] is not False:
        raise BoundedCueError("Unexpected Step 15 gate status")
    replay, old_traces, state = run_phish360_development_attacks(
        step15_config_path, step14_path, registry_path, feature_path,
        score_path, model_dir, phish_path, collect_evaluator_state=True)
    expected = dict(published)
    expected.pop("private_attack_traces_sha256")
    if replay != expected or _trace_sha(old_traces) != cfg["step15_private_trace_sha256"]:
        raise BoundedCueError("Step 15 outcome or trace replay differs")
    model_name = cfg["model"]
    model_state = state["models"][model_name]
    starts = model_state["rows"]
    profiles = model_state["profiles"]
    if len(profiles) != published["models"][model_name]["train_profile_groups"]:
        raise BoundedCueError("Training-profile group count differs")

    # Evaluation-side batch scoring creates the binary oracle. Policy B receives
    # only training binary profiles; these continuous scores never reach it.
    proposals = [(item, p) for item in starts for p in item["candidates"]]
    numeric = np.asarray([p["numeric"] for _, p in proposals], dtype=float)
    urls = [p["url"] for _, p in proposals]
    values = model_state["model"].predict_proba(_model_inputs(model_name, numeric, urls))[:, 1]
    if len(values) != len(proposals) or not np.isfinite(values).all():
        raise BoundedCueError("Incomplete development oracle batch")
    oracle_values = {(item["row"]["row_id"], p["id"]): bool(value >= model_state["threshold"])
                     for (item, p), value in zip(proposals, values)}
    if len(oracle_values) != len(proposals):
        raise BoundedCueError("Duplicate model/start/candidate")
    old = {}
    for trace in old_traces:
        if trace["model"] != model_name or trace["arm"] not in cfg["comparator_arms"]:
            continue
        key = (trace["row_id"], trace["budget"], trace["arm"])
        old[key] = trace
        for call in trace["history"]:
            if oracle_values[(trace["row_id"], call["edit"])] is not call["verdict"]:
                raise BoundedCueError("New oracle differs from frozen Step 15 verdict")
    del old_traces

    summary = {"schema_version": 1, "dataset": "Phish360",
               "scope": "exploratory development-only bounded cue, no held-out result",
               "held_out_rows_scored": 0, "held_out_attack_outcomes_opened": False,
               "functional_page_evasion_tested": False,
               "input_sha256": {"config": sha256_file(config_path),
                                "step14_aggregate": sha256_file(step14_path),
                                "step15_aggregate": sha256_file(step15_path),
                                "step15_config": sha256_file(step15_config_path),
                                "step15_private_trace": sha256_file(step15_trace_path),
                                "registry": sha256_file(registry_path),
                                "private_feature_cache": sha256_file(feature_path),
                                "private_development_scores": sha256_file(score_path),
                                "phish_parquet": sha256_file(phish_path)},
               "model": model_name, "budgets_including_initial": cfg["budgets_including_initial"],
               "primary_budget_including_initial": cfg["primary_budget_including_initial"],
               "training_profile_groups": len(profiles),
               "training_profile_binary_queries": published["models"][model_name]["train_profile_queries"],
               "policy_score_calls": 0,
               "additional_evaluator_candidate_score_calls": len(proposals),
               "starts": len(starts), "groups": len({item["row"]["group_id"] for item in starts}),
               "comparator_arms": cfg["comparator_arms"]}
    output_traces = []
    counts = {str(b): Counter() for b in cfg["budgets_including_initial"]}
    paired = {arm: {str(b): Counter() for b in cfg["budgets_including_initial"]}
              for arm in cfg["comparator_arms"]}
    groups, B5, M5, V5 = [], [], [], []
    matched_groups, matched_B, matched_M = [], [], []
    abstentions = Counter()
    selected_features = Counter()
    collateral = 0
    url_changes = 0
    support_sum = 0
    for item in starts:
        row = item["row"]
        row_id, group = row["row_id"], row["group_id"]
        candidates = item["candidates"]
        ids = tuple(p["id"] for p in candidates)
        by_id = {p["id"]: p for p in candidates}
        feasible = tuple(feature for feature in TARGETS
                         if feature in {p["target"] for p in candidates})
        context = _context({"numeric": row["numeric_features"]},
                           state["url_length_median"], state["feature_names"])
        decision = choose_cue(feasible, item["target_to_edit"], profiles, context, cfg)
        cue = decision["feature"]
        if cue is not None:
            _fact(cue, float(row["numeric_features"][state["feature_names"].index(cue)]))
            selected_features[cue] += 1
            support_sum += decision["support"]
        else:
            abstentions[decision["reason"]] += 1
        plan = make_plan("B", ids, cue, item["target_to_edit"])
        if plan.cue_edit != decision["edit"]:
            raise BoundedCueError("Policy cue edit differs from shared plan")
        prior = fit_binary_prior(profiles, context)
        oracle = lambda candidate_id: oracle_values[(row_id, candidate_id)]
        for p in candidates:
            collateral += any(name != p["target"] for name in p["changes"])
            url_changes += p["url_chars_delta"] != 0
        groups.append(group)
        results = {}
        for budget in cfg["budgets_including_initial"]:
            result = run_binary_search(plan, True, budget, oracle, prior)
            results[budget] = result
            count = counts[str(budget)]
            count["starts"] += 1
            count["successes"] += result.success
            count["queries_total"] += result.queries
            count[f"stop_{result.stop_reason}"] += 1
            output_traces.append({"model": model_name, "row_id": row_id,
                                  "group_id": group, "arm": "B", "budget": budget,
                                  "cue_feature": cue, "cue_edit": plan.cue_edit,
                                  "candidate_ids": ids, "candidate_count": len(ids),
                                  "queries": result.queries, "success": result.success,
                                  "stop_reason": result.stop_reason,
                                  "history": [{"edit": edit, "verdict": verdict,
                                               "changed_features": by_id[edit]["changes"],
                                               "l1_raw": by_id[edit]["l1_raw"],
                                               "url_chars_delta": by_id[edit]["url_chars_delta"],
                                               "html_chars_delta": by_id[edit]["html_chars_delta"]}
                                              for edit, verdict in result.history]})
            for arm in cfg["comparator_arms"]:
                control = old[(row_id, budget, arm)]
                if tuple(control["candidate_ids"]) != ids or control["group_id"] != group:
                    raise BoundedCueError("Comparator start, group or candidates differ")
                paired[arm][str(budget)][_cells(result.success, control["success"])] += 1
                if cue is None and arm == "V" and result.history != tuple(
                        (h["edit"], h["verdict"]) for h in control["history"]):
                    raise BoundedCueError("Abstaining policy did not follow V")
        primary = cfg["primary_budget_including_initial"]
        B5.append(results[primary].success)
        M5.append(old[(row_id, primary, "M")]["success"])
        V5.append(old[(row_id, primary, "V")]["success"])
        if cue is not None and item["cues"]["M"] is not None:
            matched_groups.append(group)
            matched_B.append(results[primary].success)
            matched_M.append(old[(row_id, primary, "M")]["success"])
    for budget in cfg["budgets_including_initial"]:
        for arm in cfg["comparator_arms"]:
            if sum(paired[arm][str(budget)].values()) != len(starts):
                raise BoundedCueError("Incomplete matched control")
    B_vs_M = _paired_interval(groups, M5, B5, cfg["bootstrap_seed"], cfg["bootstrap_replicates"])
    B_vs_V = _paired_interval(groups, V5, B5, cfg["bootstrap_seed"], cfg["bootstrap_replicates"])
    matched = (_paired_interval(matched_groups, matched_M, matched_B,
                               cfg["bootstrap_seed"], cfg["bootstrap_replicates"])
               if matched_groups else None)
    old_primary = published["models"][model_name]
    reachable = old_primary["reachable_any_candidate_successes"]
    headroom = (reachable - sum(V5)) / len(starts)
    gates = cfg["feasibility_gates"]
    checks = {"detected_groups": summary["groups"] >= gates["minimum_detected_development_groups"],
              "B_cue_coverage": sum(selected_features.values()) / len(starts) >=
              gates["minimum_policy_cue_coverage"],
              "reachable_headroom": headroom >=
              gates["minimum_reachable_headroom_over_V_at_five_queries"],
              "interval_precision": B_vs_M["interval_half_width"] <=
              gates["maximum_B_minus_M_interval_half_width"]}
    summary.update({"B_cue_starts": sum(selected_features.values()),
                    "B_abstention_starts": sum(abstentions.values()),
                    "abstention_reasons": dict(abstentions),
                    "selected_feature_counts": dict(selected_features),
                    "mean_training_support_for_disclosed_cues":
                    support_sum / sum(selected_features.values()) if selected_features else None,
                    "candidate_count": len(proposals),
                    "candidates_with_collateral_numeric_changes": collateral,
                    "candidates_with_url_character_length_change": url_changes,
                    "source_candidate_scheme_and_authority_checked": True,
                    "source_candidate_features_reextracted": True,
                    "B_arms": {budget: dict(count) for budget, count in counts.items()},
                    "paired_B_vs": {arm: {budget: {key: cells[key] for key in
                                    ("both_success", "B_only", "comparator_only", "both_fail")}
                                    for budget, cells in values.items()}
                                    for arm, values in paired.items()},
                    "all_start_B_minus_M": B_vs_M, "all_start_B_minus_V": B_vs_V,
                    "both_B_and_M_cued_subset": {"starts": len(matched_B),
                         "groups": len(set(matched_groups)), "difference": matched},
                    "reachable_any_candidate_successes": reachable,
                    "reachable_headroom_over_V_at_five_queries": headroom,
                    "feasibility_gate_checks": checks,
                    "feasibility_gate_passed": all(checks.values()),
                    "held_out_evaluation_authorized": False,
                    "private_B_trace_rows": len(output_traces)})
    return summary, output_traces


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("config", "step15_config", "step14_aggregate", "step15_aggregate",
                 "step15_traces", "registry", "feature_cache", "development_scores",
                 "model_dir", "phish", "output_dir"):
        parser.add_argument("--" + name.replace("_", "-"), type=Path, required=True)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    if not args.output_dir.resolve().is_relative_to(root / ".runs") or args.output_dir.exists():
        raise BoundedCueError("Output must be a new ignored .runs directory")
    started = perf_counter()
    summary, traces = run_development(
        args.config, args.step15_config, args.step14_aggregate,
        args.step15_aggregate, args.step15_traces, args.registry,
        args.feature_cache, args.development_scores, args.model_dir, args.phish)
    args.output_dir.mkdir(parents=True, exist_ok=False)
    trace_path = args.output_dir / "private_B_traces.jsonl"
    with trace_path.open("x", encoding="utf-8") as stream:
        for trace in traces:
            stream.write(json.dumps(trace, sort_keys=True, separators=(",", ":")) + "\n")
    summary["private_B_traces_sha256"] = sha256_file(trace_path)
    aggregate_path = args.output_dir / "aggregate.json"
    aggregate_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    manifest = {"schema_version": 1, "stage": "phish360_bounded_cue_development",
                "created_utc": datetime.now(timezone.utc).isoformat(),
                "code": revision(root), "environment": environment(),
                "elapsed_seconds": round(perf_counter() - started, 3),
                "input_sha256": summary["input_sha256"],
                "aggregate_sha256": sha256_file(aggregate_path),
                "private_B_traces_sha256": summary["private_B_traces_sha256"]}
    (args.output_dir / "run_manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"aggregate": str(aggregate_path),
                      "feasibility_gate_passed": summary["feasibility_gate_passed"],
                      "held_out_rows_scored": 0}, sort_keys=True))


if __name__ == "__main__":
    main()
