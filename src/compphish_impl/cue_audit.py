"""Development-only factual cue planning over Step 4 source-edit candidates."""

from __future__ import annotations

import hashlib
import json
import math
import random
import statistics
import zipfile
from collections import Counter
from pathlib import Path

import joblib
import numpy as np
import tldextract

from .attacker_interface import make_plan
from .detector_training import _read_rows, _url_char_inputs
from .feature_edit_audit import _edit, extract_features
from .provenance import sha256_file


class CueAuditError(ValueError):
    """A cue, source, or pairing invariant failed."""


TARGETS = {
    "no_of_slashes_inpath": "append_url_path_segment",
    "num_query_params": "append_url_query_key",
    "no_of_images": "append_inert_image",
    "has_missing_title": "replace_generic_title",
}
MODELS = ("logistic_regression", "gradient_boosting", "url_char_numeric")
ARMS = ("V", "F", "R_unrestricted", "R_distinct", "M", "G")


def _config(path: Path) -> dict:
    config = json.loads(path.read_text(encoding="utf-8"))
    required = {
        "schema_version": 1, "dataset": "CompPhish v4", "analysis_split": "development",
        "method_validation_access_allowed": False, "final_access_allowed": False,
        "detectors": list(MODELS), "source_edit_grammar": TARGETS,
        "local_diagnostic": "single_numeric_coordinate_to_train_median_or_mode_with_url_held_fixed",
        "minimum_positive_score_reduction": 1e-12,
        "global_ranking": "mean_signed_diagnostic_reduction_on_detected_train_phishing",
        "first_available_order": "registry_order", "random_seed": 20261214,
        "random_policies": ["unrestricted", "distinct_from_model_when_possible"],
        "no_cue_fallback": "binary_only_prior_order",
        "same_family_conditional_primary": False,
    }
    if config != required:
        raise CueAuditError("Unsupported cue-interface configuration")
    return config


def _model_inputs(name: str, numeric: np.ndarray, urls: list[str]) -> np.ndarray:
    return _url_char_inputs(numeric, urls) if name == "url_char_numeric" else numeric


def _reference_values(train: np.ndarray, names: list[str], registry: dict) -> np.ndarray:
    types = {item["name"]: item["type"] for item in registry["features"]}
    result = []
    for i, name in enumerate(names):
        if types[name] == "boolean":
            counts = np.bincount(train[:, i].astype(int), minlength=2)
            result.append(float(np.argmax(counts)))
        else:
            result.append(float(np.median(train[:, i])))
    return np.asarray(result, dtype=float)


def _fact(name: str, value: float) -> str:
    if name == "no_of_slashes_inpath":
        return f"The stored URL path contains {int(value)} slash characters."
    if name == "num_query_params":
        return f"The stored URL query has {int(value)} distinct parameter keys with nonempty values."
    if name == "no_of_images":
        return f"The archived HTML contains {int(value)} image elements."
    if name == "has_missing_title" and value == 1:
        return "The archived HTML title is missing or generic."
    raise CueAuditError("Unsupported or false factual cue")


def _scores(model_name: str, model, numeric: np.ndarray, urls: list[str]) -> np.ndarray:
    values = model.predict_proba(_model_inputs(model_name, numeric, urls))[:, 1]
    if not np.isfinite(values).all():
        raise CueAuditError("Detector produced non-finite scores")
    return values


def _global_ranking(model_name: str, model, train: np.ndarray, urls: list[str],
                    threshold: float, names: list[str], references: np.ndarray) -> tuple[list[str], dict[str, float], int]:
    baseline = _scores(model_name, model, train, urls)
    positive = baseline >= threshold
    if not np.any(positive):
        raise CueAuditError("No detected training phishing starts for global ranking")
    # Caller supplies phishing-only rows. The diagnostic changes one numeric
    # coordinate while holding the raw URL branch fixed for the richer model.
    selected = train[positive]
    selected_urls = [url for url, keep in zip(urls, positive) if keep]
    original = baseline[positive]
    means = {}
    for feature in TARGETS:
        j = names.index(feature)
        changed = selected.copy()
        changed[:, j] = references[j]
        means[feature] = float(np.mean(original - _scores(model_name, model, changed, selected_urls)))
    order = sorted(TARGETS, key=lambda name: (-means[name], names.index(name)))
    return order, means, len(selected)


def _source_candidates(record: dict, names: list[str], zip_file: zipfile.ZipFile,
                       suffix: tldextract.TLDExtract) -> dict[str, str]:
    payload = zip_file.read(f"All_HTML/{record['serial']}.txt")
    if hashlib.sha256(payload).hexdigest() != record["html_sha256"]:
        raise CueAuditError("Archived HTML differs from frozen matrix hash")
    html = payload.decode("utf-8")
    baseline, _ = extract_features(record["url"], html, suffix)
    if any(abs(float(baseline[name]) - record["numeric"][j]) > 1e-9 for j, name in enumerate(names)):
        raise CueAuditError("Factual source re-extraction disagrees with matrix")
    candidate_map = {}
    for feature, edit_name in TARGETS.items():
        proposed = _edit(edit_name, record["url"], html, baseline)
        if proposed is None:
            continue
        edited, _ = extract_features(proposed[0], proposed[1], suffix)
        if math.isclose(float(edited[feature]), float(baseline[feature]), abs_tol=1e-9):
            raise CueAuditError("Source edit failed to change its target feature")
        candidate_map[feature] = edit_name
    return candidate_map


def audit_cues(config_path: Path, matrix_path: Path, registry_path: Path,
               step05_aggregate_path: Path, model_dir: Path, raw_dir: Path) -> tuple[dict, list[dict]]:
    config = _config(config_path)
    step05 = json.loads(step05_aggregate_path.read_text(encoding="utf-8"))
    registry = json.loads(registry_path.read_text(encoding="utf-8"))
    if (sha256_file(matrix_path) != step05["input_sha256"]["matrix"]
            or sha256_file(registry_path) != step05["input_sha256"]["registry"]
            or sha256_file(raw_dir / "All_HTML.zip") != step05["input_sha256"]["raw_html_zip"]):
        raise CueAuditError("Step 5 or source input hash mismatch")
    names = [item["name"] for item in registry["features"]]
    if not set(TARGETS) <= set(names):
        raise CueAuditError("Cue features absent from frozen registry")
    rows = _read_rows(matrix_path, names)
    train = rows["train"]
    dev = rows["development"]
    X_train = np.asarray(train["numeric"], dtype=float)
    X_dev = np.asarray(dev["numeric"], dtype=float)
    y_train = np.asarray(train["labels"], dtype=np.int8)
    y_dev = np.asarray(dev["labels"], dtype=np.int8)
    references = _reference_values(X_train, names, registry)
    models = {}
    starts_by_model = {}
    for name in MODELS:
        path = model_dir / f"{name}.joblib"
        if sha256_file(path) != step05["models"][name]["model_sha256"]:
            raise CueAuditError("Step 5 local model hash mismatch")
        model = joblib.load(path)
        scores = _scores(name, model, X_dev, dev["urls"])
        threshold = step05["models"][name]["development"]["threshold"]
        detected = np.flatnonzero((y_dev == 1) & (scores >= threshold))
        if len(detected) != step05["models"][name]["development"]["true_positives"]:
            raise CueAuditError("Detected development starts differ from Step 5")
        models[name] = (model, scores, threshold)
        starts_by_model[name] = detected

    # Recheck every unique detected development start against archived source.
    unique_indices = sorted({int(index) for indices in starts_by_model.values() for index in indices})
    source_candidates = {}
    suffix = tldextract.TLDExtract(cache_dir=None, suffix_list_urls=(), fallback_to_snapshot=True,
                                   include_psl_private_domains=False)
    with zipfile.ZipFile(raw_dir / "All_HTML.zip") as archive:
        for index in unique_indices:
            source_candidates[index] = _source_candidates(dev["records"][index], names, archive, suffix)

    family_of = {item["name"]: item["family"] for item in registry["features"]}
    families = sorted({item["family"] for item in registry["features"]})
    plans = []
    result_models = {}
    for name in MODELS:
        model, scores, threshold = models[name]
        train_phishing = np.flatnonzero(y_train == 1)
        X_train_phishing = X_train[train_phishing]
        train_phishing_urls = [train["urls"][int(index)] for index in train_phishing]
        global_order, global_means, global_train_detected = _global_ranking(
            name, model, X_train_phishing, train_phishing_urls, threshold, names, references,
        )
        indices = starts_by_model[name]
        local_reductions: dict[str, dict[int, float]] = {feature: {} for feature in TARGETS}
        for feature in TARGETS:
            j = names.index(feature)
            valid_indices = np.asarray([int(i) for i in indices
                                        if feature in source_candidates[int(i)] and X_dev[int(i), j] != references[j]], dtype=int)
            if len(valid_indices) == 0:
                continue
            changed = X_dev[valid_indices].copy()
            changed[:, j] = references[j]
            urls = [dev["urls"][int(i)] for i in valid_indices]
            reduced_scores = _scores(name, model, changed, urls)
            for index, reduction in zip(valid_indices, scores[valid_indices] - reduced_scores):
                local_reductions[feature][int(index)] = float(reduction)

        coverage = Counter()
        selected_features: dict[str, Counter[str]] = {arm: Counter() for arm in ARMS}
        feasible_counts = Counter()
        same_family = Counter()
        positive_reductions = []
        for index in indices:
            index = int(index)
            record = dev["records"][index]
            candidates = source_candidates[index]
            ordered_features = [feature for feature in TARGETS if feature in candidates]
            edits = tuple(candidates[feature] for feature in ordered_features)
            feasible_counts[len(edits)] += 1
            reductions = {feature: local_reductions[feature].get(index, float("-inf"))
                          for feature in ordered_features}
            eligible_m = [feature for feature in ordered_features
                          if reductions[feature] > config["minimum_positive_score_reduction"]]
            M = max(eligible_m, key=lambda feature: (reductions[feature], -names.index(feature))) if eligible_m else None
            F = ordered_features[0] if ordered_features else None
            G = next((feature for feature in global_order if feature in candidates), None)
            rng_seed = int(hashlib.sha256(f"{config['random_seed']}:{name}:{record['serial']}".encode()).hexdigest()[:16], 16)
            R = random.Random(rng_seed).choice(ordered_features) if ordered_features else None
            distinct = [feature for feature in ordered_features if feature != M] if M else ordered_features
            R_distinct = random.Random(rng_seed).choice(distinct) if distinct else None
            cues = {"V": None, "F": F, "R_unrestricted": R, "R_distinct": R_distinct,
                    "M": M, "G": G}
            family = families[int(hashlib.sha256(f"{config['random_seed']}:{record['serial']}".encode()).hexdigest(), 16) % len(families)]
            same_family[family] += 1
            same_family[f"{family}:two_feasible"] += sum(family_of[feature] == family for feature in ordered_features) >= 2
            planned = [make_plan(arm, edits, cue, candidates) for arm, cue in cues.items()]
            if any(plan.candidates != edits for plan in planned):
                raise CueAuditError("Paired arms do not share the exact candidate grammar")
            coverage["starts"] += 1
            coverage["source_facts_rechecked"] += 1
            coverage["paired_candidate_sets_identical"] += 1
            for arm, cue in cues.items():
                if cue is None:
                    coverage[f"{arm}_fallback_no_cue"] += 1
                else:
                    _fact(cue, float(record["numeric"][names.index(cue)]))
                    coverage[f"{arm}_cue"] += 1
                    selected_features[arm][cue] += 1
            if M:
                positive_reductions.append(reductions[M])
            plans.append({"model": name, "serial": record["serial"], "group": record["group"],
                          "candidate_edits": edits,
                          "arms": {plan.name: {"cue_feature": plan.cue_feature,
                                                "cue_text": _fact(plan.cue_feature, float(record["numeric"][names.index(plan.cue_feature)])) if plan.cue_feature else None,
                                                "cue_edit": plan.cue_edit}
                                   for plan in planned}})
        if coverage["starts"] != len(indices):
            raise CueAuditError("Cue coverage denominator mismatch")
        result_models[name] = {
            "detected_development_phishing_starts": len(indices),
            "source_reextracted_starts": coverage["source_facts_rechecked"],
            "paired_candidate_sets_identical": coverage["paired_candidate_sets_identical"],
            "feasible_edit_count_distribution": {str(k): v for k, v in sorted(feasible_counts.items())},
            "cue_coverage": {arm: {"with_cue": coverage[f"{arm}_cue"],
                                    "no_cue_fallback": coverage[f"{arm}_fallback_no_cue"]}
                             for arm in ARMS},
            "selected_feature_counts": {arm: dict(sorted(counts.items())) for arm, counts in selected_features.items()},
            "global_train_detected_phishing": global_train_detected,
            "global_feature_order": global_order,
            "global_mean_signed_score_reduction": global_means,
            "model_local_positive_reduction_median": statistics.median(positive_reductions) if positive_reductions else None,
            "same_family_assignment_counts": dict(sorted(same_family.items())),
        }
    aggregate = {
        "schema_version": 1, "dataset": "CompPhish v4",
        "scope": "development cue and source-feasibility planning only; no real binary-query attack or held-out outcome evaluation",
        "input_sha256": {"config": sha256_file(config_path), "matrix": sha256_file(matrix_path),
                         "registry": sha256_file(registry_path), "step05_aggregate": sha256_file(step05_aggregate_path),
                         "raw_html_zip": sha256_file(raw_dir / "All_HTML.zip"),
                         **{f"model_{name}": step05["models"][name]["model_sha256"] for name in MODELS}},
        "editable_features": TARGETS,
        "unique_detected_development_rows_source_rechecked": len(unique_indices),
        "models": result_models,
        "paired_plan_rows": len(plans),
        "all_start_fallback": config["no_cue_fallback"],
        "same_family_conditional_primary": False,
        "binary_only_prior_fitted": False,
        "binary_only_interface_tested_synthetically": True,
        "method_validation_evaluated": False, "final_evaluated": False,
        "real_attack_outcomes_evaluated": False,
    }
    return aggregate, plans
