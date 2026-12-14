"""Step 7: offline source-edit attacks on development with a train-only binary prior.

Evaluator scores never enter the attacker. Candidate outcomes are batched for
speed, then exposed through the binary oracle one submitted query at a time.
"""

from __future__ import annotations

import hashlib
import json
import math
import zipfile
from collections import Counter, defaultdict
from functools import lru_cache
from pathlib import Path
from time import process_time
from urllib.parse import parse_qs, urlsplit, urlunsplit

import joblib
import numpy as np
import tldextract

from .attacker_interface import make_plan, run_binary_search
from .cue_audit import ARMS, MODELS, TARGETS, _model_inputs
from .detector_training import _read_rows
from .feature_edit_audit import _soup, extract_features
from .provenance import sha256_file


class AttackError(ValueError):
    """An attack protocol, input, or source invariant failed."""


def load_config(path: Path) -> dict:
    config = json.loads(path.read_text(encoding="utf-8"))
    if (config.get("schema_version") != 1 or config.get("dataset") != "CompPhish v4"
            or config.get("profiling_split") != "train" or config.get("attack_split") != "development"
            or config.get("method_validation_access_allowed") is not False
            or config.get("final_access_allowed") is not False
            or config.get("train_groups_per_detector") != 300
            or config.get("train_selection_seed") != 20261214
            or config.get("budgets_including_initial") != [2, 3, 5, 10, 20]
            or config.get("candidate_grammar") != {
                "path": ["help/", "account/overview/", "security/update/profile/"],
                "query": ["lang=en", "view=compact", "page=2"],
                "image_counts": [1, 2, 3], "title": "Account information"}
            or config.get("prior") != "train_binary_conditional_empirical_beta_1_1_min_support_20"
            or config.get("cue_variant") != "highest_train_binary_prior_probability_within_cued_feature"
            or config.get("arms") != list(ARMS)
            or config.get("oracle") != "thresholded_binary_verdict_only"
            or config.get("source_mode") != "archived_offline_inert_single_edit"
            or set(config) != {"schema_version", "dataset", "profiling_split", "attack_split",
                               "method_validation_access_allowed", "final_access_allowed",
                               "train_groups_per_detector", "train_selection_seed",
                               "budgets_including_initial", "candidate_grammar", "prior",
                               "cue_variant", "arms", "oracle", "source_mode"}):
        raise AttackError("Unsupported Step 7 configuration")
    return config


def _proposals(url: str, html: str, baseline: dict, names: list[str], grammar: dict,
               suffix: tldextract.TLDExtract) -> list[dict]:
    """Each proposal is one independent edit of the original archived source."""
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.hostname or parts.username or parts.password:
        raise AttackError("Originally feasible URL is no longer safe to edit")
    candidates = []
    for index, segment in enumerate(grammar["path"]):
        path = parts.path + ("" if parts.path.endswith("/") else "/") + segment
        candidates.append((f"path_{index}", "no_of_slashes_inpath", urlunsplit(parts._replace(path=path)), html))
    present_keys = set(parse_qs(parts.query))
    for index, key_value in enumerate(grammar["query"]):
        key, _ = key_value.split("=", 1)
        if key not in present_keys:
            query = parts.query + ("&" if parts.query else "") + key_value
            candidates.append((f"query_{index}", "num_query_params", urlunsplit(parts._replace(query=query)), html))
    for count in grammar["image_counts"]:
        soup, _ = _soup(html)
        target = soup.body or soup
        for _ in range(count):
            tag = soup.new_tag("img", alt="local audit pixel",
                               src="data:image/gif;base64,R0lGODlhAQABAAD/ACwAAAAAAQABAAACAUwAOw==")
            target.append(tag)
        candidates.append((f"image_{count}", "no_of_images", url, str(soup)))
    if baseline["has_missing_title"] == 1:
        soup, _ = _soup(html)
        if soup.title:
            soup.title.clear()
            soup.title.append(grammar["title"])
        else:
            head = soup.head
            if head is None:
                head = soup.new_tag("head")
                if soup.html:
                    soup.html.insert(0, head)
                else:
                    soup.insert(0, head)
            title = soup.new_tag("title")
            title.string = grammar["title"]
            head.append(title)
        candidates.append(("title_0", "has_missing_title", url, str(soup)))
    result = []
    for candidate_id, feature, edited_url, edited_html in candidates:
        edited_parts = urlsplit(edited_url)
        if (edited_parts.scheme, edited_parts.netloc) != (parts.scheme, parts.netloc):
            raise AttackError("Source candidate changed scheme or authority")
        values, _ = extract_features(edited_url, edited_html, suffix)
        if math.isclose(float(values[feature]), float(baseline[feature]), abs_tol=1e-9):
            raise AttackError("Source candidate did not change target feature")
        changes = {name: float(values[name]) - float(baseline[name]) for name in names
                   if not math.isclose(float(values[name]), float(baseline[name]), abs_tol=1e-9)}
        result.append({"id": candidate_id, "target": feature, "url": edited_url,
                       "numeric": [float(values[name]) for name in names],
                       "changes": changes, "l1_raw": sum(abs(delta) for delta in changes.values()),
                       "url_chars_delta": len(edited_url) - len(url),
                       "html_chars_delta": len(edited_html) - len(html)})
    if len(result) != len({item["id"] for item in result}) or len(result) < 5:
        raise AttackError("Candidate grammar has insufficient distinct source proposals")
    return result


def _context(record: dict, url_length_median: float, names: list[str]) -> tuple[int, int, int]:
    numeric = record["numeric"]
    return (int(numeric[names.index("num_query_params")] > 0),
            int(numeric[names.index("no_of_images")] > 0),
            int(numeric[names.index("url_length")] > url_length_median))


def fit_binary_prior(profiles: list[dict], context: tuple[int, int, int]):
    """Estimate flip rates from train binary probes; back off if conditional support is sparse."""
    conditional = [profile for profile in profiles if profile["context"] == context]

    @lru_cache(maxsize=None)
    def rank(remaining: tuple[str, ...], history: tuple[tuple[str, bool], ...]) -> dict[str, float]:
        if any(verdict is not True for _, verdict in history):
            raise AttackError("Prior received non-failure history")
        pools = (conditional, profiles)
        scores = {}
        for candidate in remaining:
            eligible = []
            for pool in pools:
                matched = [profile for profile in pool if candidate in profile["outcomes"]
                           and all(profile["outcomes"].get(previous) is True for previous, _ in history)]
                if len(matched) >= 20 or pool is profiles:
                    eligible = matched
                    break
            successes = sum(profile["outcomes"][candidate] is False for profile in eligible)
            scores[candidate] = (successes + 1) / (len(eligible) + 2)
        return scores

    return rank


def _select_train_indices(records: list[dict], detected: np.ndarray, count: int, seed: int,
                          model_name: str) -> list[int]:
    ranked = sorted((int(index) for index in detected),
                    key=lambda index: hashlib.sha256(
                        f"{seed}:{model_name}:{records[index]['group']}:{records[index]['serial']}".encode()).hexdigest())
    selected, groups = [], set()
    for index in ranked:
        group = records[index]["group"]
        if group not in groups:
            selected.append(index)
            groups.add(group)
        if len(selected) == count:
            break
    if len(selected) != count:
        raise AttackError("Not enough detected train groups for binary profiling")
    return selected


def _evaluate_candidates(model_name: str, model, threshold: float,
                         indices: list[int], proposals: dict[int, list[dict]]) -> dict[int, dict[str, bool]]:
    flat = [(index, proposal) for index in indices for proposal in proposals[index]]
    numeric = np.asarray([proposal["numeric"] for _, proposal in flat], dtype=float)
    urls = [proposal["url"] for _, proposal in flat]
    scores = model.predict_proba(_model_inputs(model_name, numeric, urls))[:, 1]
    if not np.isfinite(scores).all():
        raise AttackError("Non-finite edited model scores")
    result = defaultdict(dict)
    for (index, proposal), score in zip(flat, scores):
        result[index][proposal["id"]] = bool(score >= threshold)
    return dict(result)


def run_development(config_path: Path, matrix_path: Path, registry_path: Path,
                    step05_path: Path, step06_path: Path, plans_path: Path,
                    model_dir: Path, raw_dir: Path, collect_evaluator_state: bool = False
                    ) -> tuple[dict, list[dict]] | tuple[dict, list[dict], dict]:
    config = load_config(config_path)
    step05 = json.loads(step05_path.read_text(encoding="utf-8"))
    step06 = json.loads(step06_path.read_text(encoding="utf-8"))
    if (sha256_file(matrix_path) != step05["input_sha256"]["matrix"]
            or sha256_file(registry_path) != step05["input_sha256"]["registry"]
            or sha256_file(raw_dir / "All_HTML.zip") != step05["input_sha256"]["raw_html_zip"]
            or sha256_file(step05_path) != step06["input_sha256"]["step05_aggregate"]
            or sha256_file(plans_path) != step06["paired_plans_sha256"]):
        raise AttackError("Frozen Step 5/6 input hash mismatch")
    registry = json.loads(registry_path.read_text(encoding="utf-8"))
    names = [item["name"] for item in registry["features"]]
    rows = _read_rows(matrix_path, names)
    train, dev = rows["train"], rows["development"]
    train_x, dev_x = np.asarray(train["numeric"], dtype=float), np.asarray(dev["numeric"], dtype=float)
    train_y = np.asarray(train["labels"], dtype=int)
    dev_y = np.asarray(dev["labels"], dtype=int)
    dev_index = {record["serial"]: index for index, record in enumerate(dev["records"])}
    plans = [json.loads(line) for line in plans_path.read_text(encoding="utf-8").splitlines()]
    if len(plans) != step06["paired_plan_rows"]:
        raise AttackError("Step 6 paired-plan count mismatch")
    plans_by_model = defaultdict(list)
    for plan in plans:
        if plan["model"] not in MODELS or plan["serial"] not in dev_index:
            raise AttackError("Step 6 plan refers to an unexpected model or row")
        plans_by_model[plan["model"]].append(plan)
    if set(plans_by_model) != set(MODELS):
        raise AttackError("Missing model plans")
    models, train_selected, dev_selected = {}, {}, {}
    for name in MODELS:
        model_path = model_dir / f"{name}.joblib"
        if sha256_file(model_path) != step05["models"][name]["model_sha256"]:
            raise AttackError("Step 5 model hash mismatch")
        model = joblib.load(model_path)
        threshold = step05["models"][name]["development"]["threshold"]
        train_positive = model.predict_proba(_model_inputs(name, train_x, train["urls"]))[:, 1] >= threshold
        eligible = np.flatnonzero((train_y == 1) & train_positive)
        train_selected[name] = _select_train_indices(train["records"], eligible,
            config["train_groups_per_detector"], config["train_selection_seed"], name)
        dev_positive = model.predict_proba(_model_inputs(name, dev_x, dev["urls"]))[:, 1] >= threshold
        expected = set(np.flatnonzero((dev_y == 1) & dev_positive))
        actual = [dev_index[plan["serial"]] for plan in plans_by_model[name]]
        if (set(actual) != expected or len(actual) != len(expected)
                or len(actual) != step06["models"][name]["detected_development_phishing_starts"]):
            raise AttackError("Step 6 plans differ from initially detected starts")
        for plan in plans_by_model[name]:
            record = dev["records"][dev_index[plan["serial"]]]
            if plan["group"] != record["group"] or set(plan["arms"]) != set(ARMS):
                raise AttackError("Step 6 plan group or arms mismatch")
        dev_selected[name] = actual
        models[name] = (model, threshold)
    if train["groups"] & dev["groups"]:
        raise AttackError("Profiling and attack groups overlap")
    union_train = sorted({index for indices in train_selected.values() for index in indices})
    union_dev = sorted({index for indices in dev_selected.values() for index in indices})
    suffix = tldextract.TLDExtract(cache_dir=None, suffix_list_urls=(), fallback_to_snapshot=True,
                                   include_psl_private_domains=False)
    proposals = {"train": {}, "development": {}}
    with zipfile.ZipFile(raw_dir / "All_HTML.zip") as archive:
        for split, indices, data in (("train", union_train, train), ("development", union_dev, dev)):
            for index in indices:
                record = data["records"][index]
                payload = archive.read(f"All_HTML/{record['serial']}.txt")
                if hashlib.sha256(payload).hexdigest() != record["html_sha256"]:
                    raise AttackError("Archived HTML hash mismatch")
                html = payload.decode("utf-8")
                baseline, _ = extract_features(record["url"], html, suffix)
                if any(abs(float(baseline[name]) - record["numeric"][j]) > 1e-9
                       for j, name in enumerate(names)):
                    raise AttackError("Original source differs from frozen feature matrix")
                proposals[split][index] = _proposals(record["url"], html, baseline, names,
                                                     config["candidate_grammar"], suffix)
    median_url_length = float(np.median(train_x[:, names.index("url_length")]))
    budgets = config["budgets_including_initial"]
    trace_rows = []
    model_summaries = {}
    evaluator_state = {name: [] for name in MODELS} if collect_evaluator_state else None
    for name in MODELS:
        model, threshold = models[name]
        train_outcomes = _evaluate_candidates(name, model, threshold, train_selected[name], proposals["train"])
        dev_outcomes = _evaluate_candidates(name, model, threshold, dev_selected[name], proposals["development"])
        profiles = [{"context": _context(train["records"][index], median_url_length, names),
                     "outcomes": train_outcomes[index]} for index in train_selected[name]]
        priors_by_context = {}
        counts = Counter()
        changed = Counter()
        arm_budget = {arm: {budget: Counter() for budget in budgets} for arm in ARMS}
        comparisons = {arm: {budget: Counter() for budget in budgets} for arm in ARMS if arm != "V"}
        cue_covered = {arm: {budget: Counter() for budget in budgets} for arm in ARMS if arm != "V"}
        for plan in plans_by_model[name]:
            index = dev_index[plan["serial"]]
            record = dev["records"][index]
            source_candidates = proposals["development"][index]
            ids = tuple(item["id"] for item in source_candidates)
            candidate_by_id = {item["id"]: item for item in source_candidates}
            by_feature = defaultdict(list)
            for candidate in source_candidates:
                by_feature[candidate["target"]].append(candidate["id"])
                changed.update(candidate["changes"])
            if set(plan["candidate_edits"]) != {TARGETS[feature] for feature in by_feature}:
                raise AttackError("Expanded grammar differs from Step 6 feasible features")
            context = _context(record, median_url_length, names)
            if context not in priors_by_context:
                priors_by_context[context] = fit_binary_prior(profiles, context)
            prior = priors_by_context[context]
            initial_scores = prior(ids, ())
            target_to_edit = {feature: min(variants, key=lambda item: (-initial_scores[item], ids.index(item)))
                              for feature, variants in by_feature.items()}
            if evaluator_state is not None:
                evaluator_state[name].append({"serial": record["serial"], "group": record["group"],
                                               "candidate_ids": ids, "target_to_edit": target_to_edit,
                                               "outcomes": dev_outcomes[index], "prior": prior,
                                               "M_cue_feature": plan["arms"]["M"]["cue_feature"]})
            counts[len(ids)] += 1
            pair = {}
            for arm in ARMS:
                cue = plan["arms"][arm]["cue_feature"]
                search_plan = make_plan(arm, ids, cue, target_to_edit)
                if search_plan.cue_edit and search_plan.cue_edit not in by_feature[cue]:
                    raise AttackError("Cue mapped outside its target feature")
                oracle = lambda candidate_id, outcome=dev_outcomes[index]: outcome[candidate_id]
                started = process_time()
                full_trace = run_binary_search(search_plan, True, max(budgets), oracle, prior)
                full_time = process_time() - started
                # A separate replay is essential: a completed 20-query run cannot
                # be truncated to infer stop reason or cost under smaller budgets.
                for budget in budgets:
                    if budget == max(budgets):
                        trace, cpu_time = full_trace, full_time
                    else:
                        started = process_time()
                        trace = run_binary_search(search_plan, True, budget, oracle, prior)
                        cpu_time = process_time() - started
                    pair.setdefault(budget, {})[arm] = trace.success
                    stats = arm_budget[arm][budget]
                    stats["starts"] += 1
                    stats["successes"] += int(trace.success)
                    stats["queries_total"] += trace.queries
                    stats[f"stop_{trace.stop_reason}"] += 1
                    if arm != "V" and cue is not None:
                        cue_covered[arm][budget]["starts"] += 1
                        cue_covered[arm][budget]["successes"] += int(trace.success)
                    trace_rows.append({"model": name, "serial": record["serial"], "group": record["group"],
                                       "arm": arm, "budget": budget, "cue_feature": cue,
                                       "cue_edit": search_plan.cue_edit, "candidate_ids": ids,
                                       "candidate_count": len(ids), "queries": trace.queries,
                                       "success": trace.success, "stop_reason": trace.stop_reason,
                                       "history": [{"edit": edit, "verdict": verdict,
                                                    "changed_features": candidate_by_id[edit]["changes"],
                                                    "l1_raw": candidate_by_id[edit]["l1_raw"],
                                                    "url_chars_delta": candidate_by_id[edit]["url_chars_delta"],
                                                    "html_chars_delta": candidate_by_id[edit]["html_chars_delta"]}
                                                   for edit, verdict in trace.history],
                                       "cpu_seconds": cpu_time,
                                       "seed": config["train_selection_seed"]})
            for budget in budgets:
                v = pair[budget]["V"]
                for arm in comparisons:
                    a = pair[budget][arm]
                    comparisons[arm][budget]["both_success"] += int(v and a)
                    comparisons[arm][budget]["arm_only"] += int(a and not v)
                    comparisons[arm][budget]["v_only"] += int(v and not a)
                    comparisons[arm][budget]["both_fail"] += int(not v and not a)
        model_summaries[name] = {
            "starts": len(dev_selected[name]), "development_groups": len({dev["records"][i]["group"] for i in dev_selected[name]}),
            "train_profile_groups": len(profiles), "train_profile_queries": sum(1 + len(p["outcomes"]) for p in profiles),
            "candidate_count_distribution": dict(sorted((str(k), v) for k, v in counts.items())),
            "changed_feature_candidate_counts": dict(sorted(changed.items())),
            "arms": {arm: {str(budget): dict(stats) for budget, stats in values.items()}
                     for arm, values in arm_budget.items()},
            "paired_vs_V": {arm: {str(budget): {**dict(stats),
                 "difference_points": 100 * (stats["arm_only"] - stats["v_only"]) / len(dev_selected[name])}
                 for budget, stats in values.items()} for arm, values in comparisons.items()},
            "cue_covered": {arm: {str(budget): dict(stats) for budget, stats in values.items()}
                            for arm, values in cue_covered.items()},
        }
    aggregate = {"schema_version": 1, "dataset": "CompPhish v4",
                 "scope": "train binary profiling and development offline source-edit attack only",
                 "input_sha256": {"config": sha256_file(config_path), "matrix": sha256_file(matrix_path),
                                  "registry": sha256_file(registry_path), "step05_aggregate": sha256_file(step05_path),
                                  "step06_aggregate": sha256_file(step06_path), "paired_plans": sha256_file(plans_path),
                                  "raw_html_zip": sha256_file(raw_dir / "All_HTML.zip"),
                                  **{f"model_{name}": step05["models"][name]["model_sha256"] for name in MODELS}},
                 "candidate_grammar": config["candidate_grammar"],
                 "budgets_including_initial": budgets, "train_url_length_median_for_prior": median_url_length,
                 "unique_train_sources_rechecked": len(union_train), "unique_development_sources_rechecked": len(union_dev),
                 "models": model_summaries, "row_trace_count": len(trace_rows),
                 "method_validation_evaluated": False, "final_evaluated": False,
                 "functional_page_evasion_tested": False}
    if evaluator_state is not None:
        return aggregate, trace_rows, evaluator_state
    return aggregate, trace_rows
