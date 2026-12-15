"""Matched development-only Phish360 source-edit attack pilot.

The binary prior sees training verdicts only. Continuous detector scores are
used by the evaluator for cue diagnostics and to create a binary oracle, never
returned to the attacker. All starts are initially detected phishing rows.
"""

from __future__ import annotations

import hashlib
import json
import math
import random
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import urlsplit

import joblib
import numpy as np
import tldextract

from .attack_development import (_context, _evaluate_candidates, _proposals,
                                 _select_train_indices, fit_binary_prior)
from .attacker_interface import make_plan, run_binary_search
from .cue_audit import MODELS, TARGETS, _fact, _global_ranking, _model_inputs, _reference_values
from .feature_edit_audit import extract_features
from .phish360_training import FEATURE_NAMES
from .provenance import sha256_file


class Phish360AttackError(ValueError):
    """A frozen input, query budget, or paired attack invariant failed."""


ARMS = ("V", "F", "R", "R_distinct", "M", "G")


def _load_config(path: Path) -> dict:
    config = json.loads(path.read_text(encoding="utf-8"))
    expected = {
        "schema_version": 1, "dataset": "Phish360", "profiling_split": "train",
        "attack_split": "development", "held_out_attack_access_allowed": False,
        "models": list(MODELS), "primary_model": "url_char_numeric",
        "train_profile_groups_per_model": 300, "train_profile_seed": 20261215,
        "candidate_grammar": {"path": ["help/", "account/overview/", "security/update/profile/"],
                              "query": ["lang=en", "view=compact", "page=2"],
                              "image_counts": [1, 2, 3], "title": "Account information"},
        "budgets_including_initial": [2, 3, 5, 10, 20],
        "primary_budget_including_initial": 5,
        "arms": list(ARMS),
        "local_diagnostic": "single_numeric_coordinate_to_train_median_or_mode_with_url_branch_fixed",
        "minimum_positive_score_reduction": 1e-12,
        "global_ranking": "train_detected_phishing_mean_signed_diagnostic_reduction",
        "cue_variant": "highest_train_binary_prior_probability_within_cued_feature",
        "binary_prior": "train_binary_conditional_empirical_beta_1_1_min_support_20",
        "random_seed_count": 100, "random_seed_label": "phish360-development-random-cue-v1",
        "bootstrap_replicates": 1000, "bootstrap_seed": 20261216,
        "source_mode": "archived_offline_inert_single_edit",
        "primary_gate": {"minimum_detected_development_groups": 200,
                         "minimum_model_cue_coverage": .5,
                         "minimum_reachable_headroom_over_V_at_five_queries": .05,
                         "maximum_M_minus_V_interval_half_width": .08},
    }
    if config != {**expected, "step14_aggregate_sha256": config.get("step14_aggregate_sha256")}:
        raise Phish360AttackError("Unsupported Phish360 development attack protocol")
    if not isinstance(config["step14_aggregate_sha256"], str) or len(config["step14_aggregate_sha256"]) != 64:
        raise Phish360AttackError("Missing Step 14 aggregate hash")
    return config


def _draw_feature(config: dict, model: str, row_id: str, seed: int,
                  features: tuple[str, ...]) -> str | None:
    if not features:
        return None
    key = f"{config['random_seed_label']}:{seed}:{model}:{row_id}"
    value = int.from_bytes(hashlib.sha256(key.encode()).digest()[:8], "big")
    return random.Random(value).choice(features)


def _paired_interval(groups: list[str], V: list[bool], M: list[bool],
                     seed: int, replicates: int) -> dict:
    by_group: dict[str, Counter] = defaultdict(Counter)
    for group, v, m in zip(groups, V, M):
        by_group[group]["rows"] += 1
        by_group[group]["difference"] += int(m) - int(v)
    matrix = np.asarray([[value["rows"], value["difference"]]
                         for value in by_group.values()], dtype=np.int64)
    rng = np.random.default_rng(seed)
    estimates = []
    for _ in range(replicates):
        selected = rng.integers(0, len(matrix), size=len(matrix))
        rows, difference = matrix[selected].sum(axis=0)
        estimates.append(difference / rows)
    lower, upper = [float(x) for x in np.quantile(estimates, [.025, .975])]
    return {"difference": (sum(M) - sum(V)) / len(V),
            "group_bootstrap_95": [lower, upper],
            "interval_half_width": (upper - lower) / 2,
            "groups": len(by_group), "replicates": replicates}


def _load_private_training(step14: dict, feature_path: Path, score_path: Path,
                           model_dir: Path) -> tuple[dict, dict, dict]:
    if (sha256_file(feature_path) != step14["private_feature_cache_sha256"] or
            sha256_file(score_path) != step14["private_development_scores_sha256"]):
        raise Phish360AttackError("Step 14 feature or score cache hash changed")
    train, development = [], []
    with feature_path.open(encoding="utf-8") as stream:
        for line in stream:
            row = json.loads(line)
            if row["partition"] == "train":
                train.append(row)
            elif row["partition"] == "development":
                development.append(row)
            else:
                raise Phish360AttackError("Held-out or unexpected row in Step 14 feature cache")
    with score_path.open(encoding="utf-8") as stream:
        saved_scores = [json.loads(line) for line in stream]
    if (len(train) != step14["train"]["rows"] or
            len(development) != step14["development"]["rows"] or
            len(saved_scores) != len(development) or
            any(score["row_id"] != row["row_id"] or score["group_id"] != row["group_id"]
                or score["label"] != row["label"] for row, score in zip(development, saved_scores))):
        raise Phish360AttackError("Step 14 train/development cache population changed")
    if set(row["group_id"] for row in train) & set(row["group_id"] for row in development):
        raise Phish360AttackError("Train and development groups overlap")
    models = {}
    for name in MODELS:
        path = model_dir / f"{name}.joblib"
        if sha256_file(path) != step14["models"][name]["model_sha256"]:
            raise Phish360AttackError("Step 14 model binary hash changed")
        models[name] = joblib.load(path)
    return {"train": train, "development": development}, saved_scores, models


def _read_selected_html(path: Path, selected: set[str], cache: dict[str, dict]) -> dict[str, str]:
    import pyarrow.parquet as pq

    htmls = {}
    parquet = pq.ParquetFile(path)
    index = 0
    for batch in parquet.iter_batches(batch_size=32, columns=["full_html"]):
        for html in batch.column(0).to_pylist():
            row_id = f"phish:{index}"
            index += 1
            if row_id not in selected:
                continue
            if not isinstance(html, str) or hashlib.sha256(html.encode()).hexdigest() != cache[row_id]["html_sha256"]:
                raise Phish360AttackError("Selected Phish360 HTML differs from Step 14 cache")
            htmls[row_id] = html
    if set(htmls) != selected:
        raise Phish360AttackError("Selected source HTML rows are missing")
    return htmls


def run_phish360_development_attacks(config_path: Path, step14_path: Path,
                                     registry_path: Path, feature_path: Path,
                                     score_path: Path, model_dir: Path,
                                     phish_path: Path, collect_evaluator_state: bool = False
                                     ) -> tuple[dict, list[dict]] | tuple[dict, list[dict], dict]:
    config = _load_config(config_path)
    if sha256_file(step14_path) != config["step14_aggregate_sha256"]:
        raise Phish360AttackError("Step 14 aggregate hash changed")
    step14 = json.loads(step14_path.read_text(encoding="utf-8"))
    if (step14["dataset"] != "Phish360" or step14["held_out_rows_scored"] != 0 or
            step14["attack_outcomes_computed"] is not False or
            sha256_file(registry_path) != step14["input_sha256"]["poc_registry"] or
            sha256_file(phish_path) != step14["input_sha256"]["phish"]):
        raise Phish360AttackError("Step 14 source or registry provenance mismatch")
    registry = json.loads(registry_path.read_text(encoding="utf-8"))
    names = [item["name"] for item in registry["features"]]
    if names != list(FEATURE_NAMES):
        raise Phish360AttackError("Source feature order changed")
    splits, saved_scores, models = _load_private_training(
        step14, feature_path, score_path, model_dir)
    train, dev = splits["train"], splits["development"]
    X_train = np.asarray([row["numeric_features"] for row in train], dtype=float)
    X_dev = np.asarray([row["numeric_features"] for row in dev], dtype=float)
    y_train = np.asarray([row["label"] for row in train], dtype=np.int8)
    y_dev = np.asarray([row["label"] for row in dev], dtype=np.int8)
    train_urls = [row["url"] for row in train]
    dev_urls = [row["url"] for row in dev]
    references = _reference_values(X_train, names, registry)
    median_url_length = float(np.median(X_train[:, names.index("url_length")]))
    train_selected, dev_selected, initial_scores = {}, {}, {}
    for name in MODELS:
        model = models[name]
        threshold = step14["models"][name]["development"]["threshold"]
        train_scores = model.predict_proba(_model_inputs(name, X_train, train_urls))[:, 1]
        scores = model.predict_proba(_model_inputs(name, X_dev, dev_urls))[:, 1]
        prior_saved = np.asarray([row["scores"][name] for row in saved_scores])
        if not np.array_equal(scores, prior_saved):
            raise Phish360AttackError("Step 14 development score replay differs")
        initial_scores[name] = scores
        eligible_train = np.flatnonzero((y_train == 1) & (train_scores >= threshold))
        adapted = [{"serial": row["row_id"], "group": row["group_id"]} for row in train]
        train_selected[name] = _select_train_indices(adapted, eligible_train,
            config["train_profile_groups_per_model"], config["train_profile_seed"], name)
        dev_selected[name] = list(np.flatnonzero((y_dev == 1) & (scores >= threshold)))
        if len(dev_selected[name]) != step14["models"][name]["development"]["true_positives"]:
            raise Phish360AttackError("Detected development population differs from Step 14")

    union_train = sorted({i for indices in train_selected.values() for i in indices})
    union_dev = sorted({i for indices in dev_selected.values() for i in indices})
    train_cache = {row["row_id"]: row for row in train}
    dev_cache = {row["row_id"]: row for row in dev}
    chosen = {train[i]["row_id"] for i in union_train} | {dev[i]["row_id"] for i in union_dev}
    htmls = _read_selected_html(phish_path, chosen, {**train_cache, **dev_cache})
    suffix = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None,
                                   include_psl_private_domains=False)
    proposals: dict[str, list[dict]] = {}
    source_ineligible = Counter()
    for split, indices, rows in (("train", union_train, train),
                                 ("development", union_dev, dev)):
        for index in indices:
            row = rows[index]
            row_id = row["row_id"]
            html = htmls[row_id]
            baseline, _ = extract_features(row["url"], html, suffix)
            if any(not math.isclose(float(baseline[feature]), float(row["numeric_features"][j]),
                                    rel_tol=0, abs_tol=1e-9)
                   for j, feature in enumerate(names)):
                raise Phish360AttackError("Selected source differs from Step 14 feature cache")
            parts = urlsplit(row["url"])
            if parts.scheme not in {"http", "https"} or not parts.hostname or parts.username or parts.password:
                proposals[row_id] = []
                source_ineligible[f"{split}:unsafe_url"] += 1
                continue
            proposals[row_id] = _proposals(row["url"], html, baseline, names,
                                           config["candidate_grammar"], suffix)
    htmls.clear()
    budgets = config["budgets_including_initial"]
    primary_budget = config["primary_budget_including_initial"]
    trace_rows = []
    summaries = {}
    evaluator_state = {}
    for name in MODELS:
        model = models[name]
        threshold = step14["models"][name]["development"]["threshold"]
        train_indices = train_selected[name]
        dev_indices = dev_selected[name]
        train_proposals = {i: proposals[train[i]["row_id"]] for i in train_indices}
        dev_proposals = {i: proposals[dev[i]["row_id"]] for i in dev_indices}
        train_scored = [i for i in train_indices if train_proposals[i]]
        dev_scored = [i for i in dev_indices if dev_proposals[i]]
        train_outcomes = _evaluate_candidates(name, model, threshold, train_scored, train_proposals) if train_scored else {}
        dev_outcomes = _evaluate_candidates(name, model, threshold, dev_scored, dev_proposals) if dev_scored else {}
        profiles = [{"context": _context({"numeric": train[i]["numeric_features"]}, median_url_length, names),
                     "outcomes": train_outcomes.get(i, {})} for i in train_indices]
        train_phishing = np.flatnonzero(y_train == 1)
        global_order, global_means, global_train_detected = _global_ranking(
            name, model, X_train[train_phishing], [train_urls[i] for i in train_phishing],
            threshold, names, references)
        local_reductions: dict[str, dict[int, float]] = {feature: {} for feature in TARGETS}
        for feature in TARGETS:
            j = names.index(feature)
            valid = [i for i in dev_indices
                     if any(item["target"] == feature for item in dev_proposals[i])
                     and X_dev[i, j] != references[j]]
            if not valid:
                continue
            modified = X_dev[valid].copy()
            modified[:, j] = references[j]
            counterfactual = model.predict_proba(_model_inputs(name, modified,
                [dev_urls[i] for i in valid]))[:, 1]
            for index, changed_score in zip(valid, counterfactual):
                local_reductions[feature][index] = float(initial_scores[name][index] - changed_score)

        priors = {}
        counts = Counter()
        target_changes = Counter()
        cue_counts = Counter()
        feature_counts: dict[str, Counter] = {arm: Counter() for arm in ARMS}
        arm_budget = {arm: {budget: Counter() for budget in budgets} for arm in ARMS}
        paired = {arm: {budget: Counter() for budget in budgets} for arm in ARMS if arm != "V"}
        group_ids, primary_V, primary_M = [], [], []
        reachable = 0
        random_options = []
        evaluator_rows = []
        for index in dev_indices:
            row = dev[index]
            row_id = row["row_id"]
            candidates = dev_proposals[index]
            ids = tuple(item["id"] for item in candidates)
            by_id = {item["id"]: item for item in candidates}
            by_feature: dict[str, list[str]] = defaultdict(list)
            for item in candidates:
                by_feature[item["target"]].append(item["id"])
                target_changes.update(item["changes"].keys())
            feasible = tuple(feature for feature in TARGETS if feature in by_feature)
            cue_m_options = {feature: local_reductions[feature].get(index, float("-inf"))
                             for feature in feasible}
            positive = [feature for feature in feasible
                        if cue_m_options[feature] > config["minimum_positive_score_reduction"]]
            M = max(positive, key=lambda feature: (cue_m_options[feature], -names.index(feature))) if positive else None
            F = feasible[0] if feasible else None
            G = next((feature for feature in global_order if feature in feasible), None)
            R = _draw_feature(config, name, row_id, 0, feasible)
            distinct = tuple(feature for feature in feasible if feature != M) if M else feasible
            R_distinct = _draw_feature(config, name, row_id, 0, distinct)
            cues = {"V": None, "F": F, "R": R, "R_distinct": R_distinct, "M": M, "G": G}
            for cue in cues.values():
                if cue is not None:
                    _fact(cue, float(row["numeric_features"][names.index(cue)]))
            context = _context({"numeric": row["numeric_features"]}, median_url_length, names)
            if context not in priors:
                priors[context] = fit_binary_prior(profiles, context)
            prior = priors[context]
            prior_scores = prior(ids, ()) if ids else {}
            target_to_edit = {feature: min(variants,
                key=lambda item: (-prior_scores[item], ids.index(item)))
                for feature, variants in by_feature.items()}
            if collect_evaluator_state:
                evaluator_rows.append({"index": index, "row": row,
                                       "candidates": candidates, "cues": cues,
                                       "target_to_edit": target_to_edit})
            plans = {arm: make_plan(arm, ids, cue, target_to_edit)
                     for arm, cue in cues.items()}
            if any(plan.candidates != ids for plan in plans.values()):
                raise Phish360AttackError("Matched arms differ in candidate grammar")
            counts[len(ids)] += 1
            reachable += any(verdict is False for verdict in dev_outcomes.get(index, {}).values())
            group_ids.append(row["group_id"])
            cue_counts["starts"] += 1
            cue_counts["M_with_cue"] += M is not None
            cue_counts["M_no_cue_fallback"] += M is None
            cue_counts["source_ineligible"] += not ids
            pair_by_budget = defaultdict(dict)
            oracle = lambda candidate_id, outcomes=dev_outcomes.get(index, {}): outcomes[candidate_id]
            for arm in ARMS:
                cue = cues[arm]
                if cue:
                    feature_counts[arm][cue] += 1
                plan = plans[arm]
                for budget in budgets:
                    result = run_binary_search(plan, True, budget, oracle, prior)
                    pair_by_budget[budget][arm] = result.success
                    stats = arm_budget[arm][budget]
                    stats["starts"] += 1
                    stats["successes"] += result.success
                    stats["queries_total"] += result.queries
                    stats[f"stop_{result.stop_reason}"] += 1
                    trace_rows.append({"model": name, "row_id": row_id,
                        "group_id": row["group_id"], "arm": arm, "budget": budget,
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
            primary_V.append(pair_by_budget[primary_budget]["V"])
            primary_M.append(pair_by_budget[primary_budget]["M"])
            for budget in budgets:
                v = pair_by_budget[budget]["V"]
                for arm in paired:
                    a = pair_by_budget[budget][arm]
                    paired[arm][budget]["both_success"] += v and a
                    paired[arm][budget]["arm_only"] += a and not v
                    paired[arm][budget]["v_only"] += v and not a
                    paired[arm][budget]["both_fail"] += not v and not a
            # Reuse each feasible cue's exact five-query search outcome for all
            # 100 seeded draws; random seeds are sensitivity, not new samples.
            option_success = {}
            for feature in feasible:
                plan = make_plan("R", ids, feature, target_to_edit)
                option_success[feature] = run_binary_search(
                    plan, True, primary_budget, oracle, prior).success
            random_options.append((row_id, feasible, option_success))
        interval = _paired_interval(group_ids, primary_V, primary_M,
                                    config["bootstrap_seed"], config["bootstrap_replicates"])
        headroom = reachable / len(dev_indices) - sum(primary_V) / len(dev_indices)
        random_rates = []
        for seed in range(config["random_seed_count"]):
            successes = sum(options[_draw_feature(config, name, row_id, seed, features)]
                            if features else False
                            for row_id, features, options in random_options)
            random_rates.append(successes / len(dev_indices))
        random_differences = [sum(primary_M) / len(dev_indices) - value for value in random_rates]
        gate = config["primary_gate"]
        gate_checks = {
            "detected_groups": interval["groups"] >= gate["minimum_detected_development_groups"],
            "M_cue_coverage": cue_counts["M_with_cue"] / len(dev_indices) >= gate["minimum_model_cue_coverage"],
            "reachable_headroom": headroom >= gate["minimum_reachable_headroom_over_V_at_five_queries"],
            "interval_precision": interval["interval_half_width"] <= gate["maximum_M_minus_V_interval_half_width"],
        }
        summaries[name] = {
            "starts": len(dev_indices),
            "development_groups": interval["groups"],
            "all_development_phishing_rows": int((y_dev == 1).sum()),
            "train_profile_groups": len(profiles),
            "train_profile_queries": sum(1 + len(p["outcomes"]) for p in profiles),
            "candidate_count_distribution": dict(sorted((str(k), v) for k, v in counts.items())),
            "changed_feature_candidate_counts": dict(sorted(target_changes.items())),
            "cue_coverage": {"M_with_cue": cue_counts["M_with_cue"],
                             "M_no_cue_fallback": cue_counts["M_no_cue_fallback"],
                             "source_ineligible": cue_counts["source_ineligible"]},
            "cue_feature_counts": {arm: dict(sorted(values.items())) for arm, values in feature_counts.items()},
            "global_feature_order": global_order,
            "global_mean_signed_score_reduction": global_means,
            "global_train_detected_phishing": global_train_detected,
            "arms": {arm: {str(budget): dict(stats) for budget, stats in values.items()}
                     for arm, values in arm_budget.items()},
            "paired_vs_V": {arm: {str(budget): {**dict(stats),
                "difference_points": 100 * (stats["arm_only"] - stats["v_only"]) / len(dev_indices)}
                for budget, stats in values.items()} for arm, values in paired.items()},
            "primary_M_minus_V": interval,
            "reachable_any_candidate_successes": reachable,
            "reachable_headroom_over_V_at_five_queries": headroom,
            "random_100_seed_primary_success_rate": {
                "min": min(random_rates), "median": float(np.median(random_rates)),
                "max": max(random_rates),
                "fifth_and_ninety_fifth_percentile": [float(x) for x in np.quantile(random_rates, [.05, .95])]},
            "M_minus_random_100_seed_difference": {
                "min": min(random_differences), "median": float(np.median(random_differences)),
                "max": max(random_differences),
                "fifth_and_ninety_fifth_percentile": [float(x) for x in np.quantile(random_differences, [.05, .95])]},
            "primary_gate_checks": gate_checks,
            "primary_gate_passed": all(gate_checks.values()),
        }
        if collect_evaluator_state:
            evaluator_state[name] = {"model": model, "threshold": threshold,
                                     "profiles": profiles, "rows": evaluator_rows}
    primary = summaries[config["primary_model"]]
    aggregate = {
        "schema_version": 1, "dataset": "Phish360",
        "scope": "train-only binary profiling and development-only offline source edits",
        "input_sha256": {"config": sha256_file(config_path),
            "step14_aggregate": sha256_file(step14_path),
            "poc_registry": sha256_file(registry_path),
            "private_feature_cache": sha256_file(feature_path),
            "private_development_scores": sha256_file(score_path),
            "phish_parquet": sha256_file(phish_path),
            **{f"model_{name}": step14["models"][name]["model_sha256"] for name in MODELS}},
        "budgets_including_initial": budgets,
        "primary_budget_including_initial": primary_budget,
        "candidate_grammar": config["candidate_grammar"],
        "train_url_length_median_for_binary_prior": median_url_length,
        "unique_train_sources_rechecked": len(union_train),
        "unique_development_sources_rechecked": len(union_dev),
        "source_ineligible_counts": dict(sorted(source_ineligible.items())),
        "models": summaries,
        "row_trace_count": len(trace_rows),
        "primary_model": config["primary_model"],
        "primary_development_gate_passed": primary["primary_gate_passed"],
        "primary_gate": config["primary_gate"],
        "random_seed_count": config["random_seed_count"],
        "held_out_rows_scored": 0, "held_out_attack_outcomes_opened": False,
        "functional_page_evasion_tested": False,
    }
    if collect_evaluator_state:
        return aggregate, trace_rows, {"models": evaluator_state,
                                       "feature_names": names,
                                       "url_length_median": median_url_length}
    return aggregate, trace_rows
