"""Exploratory, development-only representation bridge for Step 17.

The same archived source proposals, starts, cues, train-fitted source prior,
and binary-query algorithm are used in every representation. This is a
controlled representation ablation of the Step 15 grammar, not a replay of the
different CompPhish PoC abstract-candidate grammar.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np

from .attack_development import _context, fit_binary_prior
from .attacker_interface import make_plan, run_binary_search
from .cue_audit import MODELS, _model_inputs
from .phish360_dev_attacks import ARMS, _load_config as load_step15_config
from .phish360_dev_attacks import run_phish360_development_attacks
from .provenance import sha256_file


class RepresentationBridgeError(ValueError):
    """A pinned input or same-policy bridge invariant failed."""


REPRESENTATIONS = ("target_only_numeric", "reextracted_numeric", "full_source")


def load_config(path: Path) -> dict:
    config = json.loads(path.read_text(encoding="utf-8"))
    expected = {
        "schema_version": 1, "dataset": "Phish360",
        "analysis_split": "development", "held_out_access_allowed": False,
        "interpretation": "exploratory_mechanism_diagnostic_not_original_poc_reproduction",
        "step14_aggregate_sha256": "42274920474a203b87f1009b6ee2f4ae85531054e1193d474a9d98cde08421d2",
        "step15_aggregate_sha256": "bcde03fe441d5124f7eaeb2876d57c1978a1868731270ab428e129f83b6e981b",
        "step15_config_sha256": "531c0155b8bbfc6484377834cc1ed6f662bfea1c18dd72bfe33442a1e7fa6dab",
        "step15_private_trace_sha256": "ab0c1b53bf94c9a0e3e3389782ff73cf49f8a9e1ef76e513f74bc71dc43141c7",
        "models": list(MODELS), "arms": list(ARMS),
        "budgets_including_initial": [2, 3, 5, 10, 20],
        "primary_budget_including_initial": 5,
        "representations": list(REPRESENTATIONS),
        "prior": "reuse_step15_train_binary_source_profile_without_refitting",
        "cue_policy": "reuse_step15_per_start_cues_and_cue_variant",
        "bootstrap_replicates": 1000, "bootstrap_seed": 20261217,
        "confirmation_claim_allowed": False,
    }
    if config != expected:
        raise RepresentationBridgeError("Unsupported or changed representation-bridge protocol")
    return config


def make_counterfactual_inputs(rows: list[dict], feature_names: list[str]
                               ) -> tuple[dict[str, tuple[np.ndarray, list[str]]], list[tuple[str, str]]]:
    """Build three model inputs from the exact same edited-source proposals."""
    target_only, reextracted, original_urls, edited_urls, labels = [], [], [], [], []
    positions = {name: i for i, name in enumerate(feature_names)}
    for item in rows:
        row = item["row"]
        original = np.asarray(row["numeric_features"], dtype=float)
        for proposal in item["candidates"]:
            full = np.asarray(proposal["numeric"], dtype=float)
            target = proposal["target"]
            if target not in positions or full.shape != original.shape:
                raise RepresentationBridgeError("Candidate target or feature shape differs")
            only = original.copy()
            only[positions[target]] = full[positions[target]]
            if only[positions[target]] == original[positions[target]]:
                raise RepresentationBridgeError("Target-only candidate did not change its target")
            target_only.append(only)
            reextracted.append(full)
            original_urls.append(row["url"])
            edited_urls.append(proposal["url"])
            labels.append((row["row_id"], proposal["id"]))
    if not labels or len(labels) != len(set(labels)):
        raise RepresentationBridgeError("Missing or duplicate model/start/candidate inputs")
    inputs = {
        "target_only_numeric": (np.asarray(target_only), original_urls),
        "reextracted_numeric": (np.asarray(reextracted), original_urls),
        "full_source": (np.asarray(reextracted), edited_urls),
    }
    return inputs, labels


def group_interval(groups: list[str], signed_values: list[int], seed: int,
                   replicates: int) -> dict:
    if len(groups) != len(signed_values) or not groups:
        raise RepresentationBridgeError("Unpaired group interval input")
    by_group: dict[str, Counter] = defaultdict(Counter)
    for group, value in zip(groups, signed_values):
        by_group[group]["rows"] += 1
        by_group[group]["signed"] += value
    matrix = np.asarray([[count["rows"], count["signed"]]
                         for count in by_group.values()], dtype=np.int64)
    rng = np.random.default_rng(seed)
    estimates = []
    for _ in range(replicates):
        sample = rng.integers(0, len(matrix), size=len(matrix))
        rows, signed = matrix[sample].sum(axis=0)
        estimates.append(signed / rows)
    lower, upper = [float(value) for value in np.quantile(estimates, [.025, .975])]
    return {"difference": sum(signed_values) / len(signed_values),
            "group_bootstrap_95": [lower, upper], "groups": len(by_group),
            "replicates": replicates}


def _trace_sha(rows: list[dict]) -> str:
    digest = hashlib.sha256()
    for row in rows:
        digest.update(json.dumps(row, sort_keys=True, separators=(",", ":")).encode() + b"\n")
    return digest.hexdigest()


def run_bridge(config_path: Path, step15_config_path: Path, step14_path: Path,
               step15_path: Path, step15_trace_path: Path, registry_path: Path,
               feature_path: Path, score_path: Path, model_dir: Path,
               phish_path: Path) -> tuple[dict, list[dict]]:
    config = load_config(config_path)
    for label, path in (("step14_aggregate", step14_path),
                        ("step15_aggregate", step15_path),
                        ("step15_config", step15_config_path),
                        ("step15_private_trace", step15_trace_path)):
        if sha256_file(path) != config[f"{label}_sha256"]:
            raise RepresentationBridgeError(f"Pinned {label} hash changed")
    step15_config = load_step15_config(step15_config_path)
    published = json.loads(step15_path.read_text(encoding="utf-8"))
    if (published["private_attack_traces_sha256"] != config["step15_private_trace_sha256"]
            or published["held_out_rows_scored"] != 0
            or published["primary_development_gate_passed"] is not False
            or step15_config["budgets_including_initial"] != config["budgets_including_initial"]):
        raise RepresentationBridgeError("Step 15 protocol or no-go decision differs")

    replay, source_traces, state = run_phish360_development_attacks(
        step15_config_path, step14_path, registry_path, feature_path,
        score_path, model_dir, phish_path, collect_evaluator_state=True)
    expected_replay = dict(published)
    expected_replay.pop("private_attack_traces_sha256")
    if replay != expected_replay or _trace_sha(source_traces) != config["step15_private_trace_sha256"]:
        raise RepresentationBridgeError("Step 15 source outcome or private traces did not replay")
    del source_traces

    feature_names = state["feature_names"]
    budgets = config["budgets_including_initial"]
    primary = config["primary_budget_including_initial"]
    summaries = {}
    private_rows = []
    for model_name in MODELS:
        model_state = state["models"][model_name]
        model = model_state["model"]
        threshold = model_state["threshold"]
        starts = model_state["rows"]
        inputs, labels = make_counterfactual_inputs(starts, feature_names)
        verdicts = {}
        for representation, (numeric, urls) in inputs.items():
            scores = model.predict_proba(_model_inputs(model_name, numeric, urls))[:, 1]
            if len(scores) != len(labels) or not np.isfinite(scores).all():
                raise RepresentationBridgeError("Non-finite or incomplete bridge scores")
            verdicts[representation] = {key: bool(score >= threshold)
                                        for key, score in zip(labels, scores)}
        if model_name != "url_char_numeric" and verdicts["reextracted_numeric"] != verdicts["full_source"]:
            raise RepresentationBridgeError("Numeric-only detector changed with URL text alone")

        candidate_counts = {rep: Counter() for rep in REPRESENTATIONS}
        per_target = defaultdict(lambda: {rep: Counter() for rep in REPRESENTATIONS})
        transitions = {"target_to_reextracted": Counter(),
                       "reextracted_to_source": Counter()}
        arm_counts = {rep: {arm: {budget: Counter() for budget in budgets} for arm in ARMS}
                      for rep in REPRESENTATIONS}
        paired_counts = {rep: {arm: {budget: Counter() for budget in budgets}
                               for arm in ARMS if arm != "V"} for rep in REPRESENTATIONS}
        first_source_query = {arm: defaultdict(Counter) for arm in ("V", "M")}
        groups, primary_outcomes = [], {rep: {"V": [], "M": []} for rep in REPRESENTATIONS}
        reachable = Counter()
        for item in starts:
            row = item["row"]
            row_id, group_id = row["row_id"], row["group_id"]
            ids = tuple(proposal["id"] for proposal in item["candidates"])
            target_by_id = {proposal["id"]: proposal["target"] for proposal in item["candidates"]}
            context = _context({"numeric": row["numeric_features"]},
                               state["url_length_median"], feature_names)
            prior = fit_binary_prior(model_state["profiles"], context)
            plans = {arm: make_plan(arm, ids, item["cues"][arm], item["target_to_edit"])
                     for arm in ARMS}
            groups.append(group_id)
            for proposal in item["candidates"]:
                key = (row_id, proposal["id"])
                target = proposal["target"]
                for rep in REPRESENTATIONS:
                    candidate_counts[rep]["attempts"] += 1
                    candidate_counts[rep]["flips"] += not verdicts[rep][key]
                    per_target[target][rep]["attempts"] += 1
                    per_target[target][rep]["flips"] += not verdicts[rep][key]
                for label, left, right in (
                    ("target_to_reextracted", "target_only_numeric", "reextracted_numeric"),
                    ("reextracted_to_source", "reextracted_numeric", "full_source"),
                ):
                    lflip, rflip = not verdicts[left][key], not verdicts[right][key]
                    transitions[label]["gained_flips"] += rflip and not lflip
                    transitions[label]["lost_flips"] += lflip and not rflip
            for rep in REPRESENTATIONS:
                oracle = lambda candidate_id, rep=rep: verdicts[rep][(row_id, candidate_id)]
                reachable[rep] += any(not verdicts[rep][(row_id, candidate_id)] for candidate_id in ids)
                paired_by_budget = defaultdict(dict)
                for arm in ARMS:
                    for budget in budgets:
                        result = run_binary_search(plans[arm], True, budget, oracle, prior)
                        paired_by_budget[budget][arm] = result.success
                        count = arm_counts[rep][arm][budget]
                        count["starts"] += 1
                        count["successes"] += result.success
                        count["queries_total"] += result.queries
                        count[f"stop_{result.stop_reason}"] += 1
                        if (rep == "full_source" and budget == 2 and arm in first_source_query
                                and result.history):
                            target = target_by_id[result.history[0][0]]
                            first_source_query[arm][target]["attempts"] += 1
                            first_source_query[arm][target]["flips"] += result.success
                        private_rows.append({"model": model_name, "row_id": row_id,
                                             "group_id": group_id, "representation": rep,
                                             "arm": arm, "budget": budget,
                                             "queries": result.queries, "success": result.success,
                                             "history": result.history})
                for budget in budgets:
                    v = paired_by_budget[budget]["V"]
                    for arm in ARMS:
                        if arm == "V":
                            continue
                        a = paired_by_budget[budget][arm]
                        counter = paired_counts[rep][arm][budget]
                        counter["both_success"] += a and v
                        counter["arm_only"] += a and not v
                        counter["v_only"] += v and not a
                        counter["both_fail"] += not a and not v
                primary_outcomes[rep]["V"].append(paired_by_budget[primary]["V"])
                primary_outcomes[rep]["M"].append(paired_by_budget[primary]["M"])

        original = published["models"][model_name]
        for arm in ARMS:
            for budget in budgets:
                if dict(arm_counts["full_source"][arm][budget]) != original["arms"][arm][str(budget)]:
                    raise RepresentationBridgeError("Full-source attack did not reproduce Step 15")
        if reachable["full_source"] != original["reachable_any_candidate_successes"]:
            raise RepresentationBridgeError("Full-source reachability did not reproduce Step 15")
        intervals = {}
        for rep in REPRESENTATIONS:
            differences = [int(m) - int(v) for m, v in zip(
                primary_outcomes[rep]["M"], primary_outcomes[rep]["V"])]
            intervals[rep] = group_interval(groups, differences,
                                            config["bootstrap_seed"], config["bootstrap_replicates"])
        target_gap = [int(m) - int(v) - int(ms) + int(vs)
                      for m, v, ms, vs in zip(
                          primary_outcomes["target_only_numeric"]["M"],
                          primary_outcomes["target_only_numeric"]["V"],
                          primary_outcomes["full_source"]["M"],
                          primary_outcomes["full_source"]["V"])]
        summaries[model_name] = {
            "starts": len(starts), "development_groups": len(set(groups)),
            "candidate_counts": {rep: dict(count) for rep, count in candidate_counts.items()},
            "candidate_flips_by_target": {target: {rep: dict(count) for rep, count in values.items()}
                                          for target, values in sorted(per_target.items())},
            "candidate_flip_transitions": {label: dict(count) for label, count in transitions.items()},
            "source_first_query_by_target": {arm: {target: dict(count) for target, count in values.items()}
                                             for arm, values in first_source_query.items()},
            "reachable_starts": dict(reachable),
            "arms": {rep: {arm: {str(budget): dict(count) for budget, count in values.items()}
                           for arm, values in arms.items()} for rep, arms in arm_counts.items()},
            "paired_vs_V": {rep: {arm: {str(budget): {**dict(count),
                "difference_points": 100 * (count["arm_only"] - count["v_only"]) / len(starts)}
                for budget, count in values.items()} for arm, values in arms.items()}
                for rep, arms in paired_counts.items()},
            "primary_M_minus_V": intervals,
            "primary_target_only_minus_source_MV": group_interval(
                groups, target_gap, config["bootstrap_seed"] + 1,
                config["bootstrap_replicates"]),
        }
    aggregate = {
        "schema_version": 1, "dataset": "Phish360", "scope": "development_only_representation_bridge",
        "interpretation": config["interpretation"],
        "input_sha256": {"config": sha256_file(config_path),
                         "step14_aggregate": sha256_file(step14_path),
                         "step15_aggregate": sha256_file(step15_path),
                         "step15_config": sha256_file(step15_config_path),
                         "step15_private_trace": sha256_file(step15_trace_path)},
        "representations": list(REPRESENTATIONS), "arms": list(ARMS),
        "budgets_including_initial": budgets, "primary_budget_including_initial": primary,
        "models": summaries, "private_trace_rows": len(private_rows),
        "confirmation_claim_allowed": False,
        "held_out_rows_scored": 0, "held_out_attack_outcomes_opened": False,
        "functional_page_evasion_tested": False,
    }
    return aggregate, private_rows
