"""Train development-only reference and URL-character detector baselines.

Method-validation and final rows are read as CSV records but skipped before
feature conversion, fitting, model selection, or scoring. Model binaries and
row-level predictions stay in ignored local output.
"""

from __future__ import annotations

import csv
import hashlib
import importlib.metadata
import itertools
import json
import math
import platform
import warnings
import zipfile
from pathlib import Path

import joblib
import numpy as np
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.exceptions import ConvergenceWarning
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, brier_score_loss, roc_auc_score
from sklearn.pipeline import Pipeline, make_pipeline
from sklearn.preprocessing import StandardScaler
import tldextract

from .feature_edit_audit import EDIT_NAMES, _edit, extract_features
from .provenance import sha256_file


class TrainingError(ValueError):
    """A protocol, provenance, or fit invariant failed."""


PINNED = {"python": "3.14.5", "scikit-learn": "1.8.0", "numpy": "2.4.4",
          "scipy": "1.17.1", "joblib": "1.5.3"}


def _load_config(path: Path) -> dict:
    config = json.loads(path.read_text(encoding="utf-8"))
    required = {
        "schema_version": 1, "dataset": "CompPhish v4", "train_split": "train",
        "selection_split": "development", "primary_rows_only": True,
        "method_validation_access_allowed": False, "final_access_allowed": False,
        "seed": 20261121, "development_fpr_target": 0.02,
        "reference": {
            "logistic_regression": {"C": [0.01, 0.1, 1.0, 10.0], "penalty": "l2", "solver": "lbfgs",
                                    "max_iter": 2000, "standardize_train_only": True},
            "gradient_boosting": {"max_depth": [1, 2, 3], "n_estimators": [100, 200],
                                  "learning_rate": 0.05, "min_samples_leaf": 20, "subsample": 1.0},
        },
        "url_char_numeric": {"analyzer": "char", "ngram_range": [3, 5], "min_df": 2,
                             "max_features": 50000, "sublinear_tf": True,
                             "classifier": "logistic_regression", "solver": "liblinear",
                             "C": [0.1, 1.0, 10.0], "max_iter": 2000},
        "selection_metric": "development_average_precision",
        "stronger_gate": {"relative_to": "gradient_boosting",
                          "minimum_recall_gain_at_target_fpr": 0.03,
                          "minimum_average_precision_gain": 0.0},
    }
    if config != required:
        raise TrainingError("Unsupported detector-training configuration")
    return config


def _versions() -> dict[str, str]:
    actual = {"python": platform.python_version(),
              **{name: importlib.metadata.version(name) for name in PINNED if name != "python"}}
    if actual != PINNED:
        raise TrainingError(f"Pinned training environment differs: {actual}")
    return actual


def _read_rows(matrix_path: Path, feature_names: list[str]) -> dict[str, dict[str, object]]:
    rows: dict[str, dict[str, object]] = {
        split: {"numeric": [], "urls": [], "labels": [], "serials": set(), "groups": set(), "records": []}
        for split in ("train", "development")
    }
    with matrix_path.open(newline="", encoding="utf-8") as stream:
        reader = csv.DictReader(stream)
        required = {"serial_number", "url", "label", "split", "group_id", "included_primary", "html_sha256", *feature_names}
        if not reader.fieldnames or not required <= set(reader.fieldnames):
            raise TrainingError("Feature matrix lacks required columns")
        for row in reader:
            split = row["split"]
            if split not in rows:
                # CSV decoding has occurred; no outcome or model-input field is used.
                continue
            if row["included_primary"] != "1":
                continue
            target = rows[split]
            serial = row["serial_number"]
            if serial in target["serials"] or row["label"] not in {"0", "1"}:
                raise TrainingError("Duplicate or malformed primary training row")
            values = [float(row[name]) for name in feature_names]
            if not all(math.isfinite(value) for value in values):
                raise TrainingError("Non-finite source-derived detector input")
            target["serials"].add(serial)
            target["groups"].add(row["group_id"])
            target["numeric"].append(values)
            target["urls"].append(row["url"])
            target["labels"].append(int(row["label"]))
            target["records"].append({"serial": serial, "group": row["group_id"],
                                      "label": int(row["label"]), "url": row["url"],
                                      "html_sha256": row["html_sha256"], "numeric": values})
    if len(rows["train"]["numeric"]) != 9214 or len(rows["development"]["numeric"]) != 2303:
        raise TrainingError("Unexpected train/development row counts")
    if rows["train"]["groups"] & rows["development"]["groups"]:
        raise TrainingError("Connected groups cross train/development")
    if rows["train"]["serials"] & rows["development"]["serials"]:
        raise TrainingError("Primary serials cross train/development")
    return rows


def _threshold(scores: np.ndarray, labels: np.ndarray, fpr_target: float) -> float:
    benign = scores[labels == 0]
    if not len(benign) or not np.isfinite(scores).all():
        raise TrainingError("Missing benign scores or non-finite predictions")
    options = np.append(np.unique(scores), np.nextafter(np.max(scores), np.inf))
    for value in options:
        if np.count_nonzero(benign >= value) / len(benign) <= fpr_target:
            return float(value)
    raise TrainingError("No valid development operating threshold")


def _wilson(successes: int, total: int) -> list[float]:
    z = 1.959963984540054
    p = successes / total
    denominator = 1 + z*z/total
    center = (p + z*z/(2*total)) / denominator
    radius = z * math.sqrt(p*(1-p)/total + z*z/(4*total*total)) / denominator
    return [center-radius, center+radius]


def _calibration_error(labels: np.ndarray, scores: np.ndarray) -> float:
    bins = np.minimum((scores * 10).astype(int), 9)
    total = len(labels)
    return float(sum(np.count_nonzero(bins == k) / total *
                     abs(float(np.mean(labels[bins == k])) - float(np.mean(scores[bins == k])))
                     for k in range(10) if np.any(bins == k)))


def _metrics(scores: np.ndarray, labels: np.ndarray, fpr_target: float) -> dict:
    threshold = _threshold(scores, labels, fpr_target)
    predicted = scores >= threshold
    benign = labels == 0
    phishing = labels == 1
    fp = int(np.count_nonzero(predicted & benign))
    tp = int(np.count_nonzero(predicted & phishing))
    benign_n = int(np.count_nonzero(benign))
    phishing_n = int(np.count_nonzero(phishing))
    return {
        "rows": len(labels), "benign": benign_n, "phishing": phishing_n,
        "threshold": threshold, "false_positives": fp, "true_positives": tp,
        "fpr": fp / benign_n, "fpr_wilson_95": _wilson(fp, benign_n),
        "recall": tp / phishing_n, "recall_wilson_95": _wilson(tp, phishing_n),
        "precision": tp / (tp + fp) if tp + fp else 0.0,
        "roc_auc": float(roc_auc_score(labels, scores)),
        "average_precision": float(average_precision_score(labels, scores)),
        "brier_score": float(brier_score_loss(labels, scores)),
        "ece_10_equal_width": _calibration_error(labels, scores),
    }


def _numeric_model(name: str, params: dict, config: dict):
    if name == "logistic_regression":
        return make_pipeline(StandardScaler(), LogisticRegression(
            C=params["C"], l1_ratio=0, solver="lbfgs", max_iter=2000,
            random_state=config["seed"],
        ))
    specification = config["reference"]["gradient_boosting"]
    return GradientBoostingClassifier(
        max_depth=params["max_depth"], n_estimators=params["n_estimators"],
        learning_rate=specification["learning_rate"],
        min_samples_leaf=specification["min_samples_leaf"],
        subsample=specification["subsample"], random_state=config["seed"],
    )


def _numeric_grid(name: str, config: dict) -> list[dict]:
    settings = config["reference"][name]
    if name == "logistic_regression":
        return [{"C": C} for C in settings["C"]]
    return [{"max_depth": depth, "n_estimators": estimators}
            for depth, estimators in itertools.product(settings["max_depth"], settings["n_estimators"])]


def _fit(model, X, y) -> None:
    with warnings.catch_warnings():
        warnings.simplefilter("error", ConvergenceWarning)
        model.fit(X, y)


def _select(candidates: list[dict], name: str) -> dict:
    def key(candidate):
        params = candidate["params"]
        tie = (params["C"],) if "C" in params else (params["max_depth"], params["n_estimators"])
        return (-round(candidate["development_average_precision"], 12), tie)
    return sorted(candidates, key=key)[0]


def _url_char_inputs(numeric: np.ndarray, urls: list[str]) -> np.ndarray:
    joined = np.empty((len(urls), numeric.shape[1] + 1), dtype=object)
    joined[:, :numeric.shape[1]] = numeric
    joined[:, -1] = urls
    return joined


def _edit_sensitivity(raw_dir: Path, step04: dict, development: dict, feature_names: list[str],
                      fitted_models: dict, development_scores: dict, model_metrics: dict) -> dict:
    zip_path = raw_dir / "All_HTML.zip"
    if sha256_file(zip_path) != step04["source_sha256"]["All_HTML.zip"]:
        raise TrainingError("HTML archive differs from Step 4 source audit")
    sample_spec = step04["edit_sample"]
    if sample_spec["split"] != "development" or sample_spec["label_counts"] != {"0": 100, "1": 100}:
        raise TrainingError("Unexpected Step 4 edit sample design")
    records = development["records"]
    selected_indices = []
    selected_groups = set()
    for label in (0, 1):
        candidates = sorted(
            (index for index, record in enumerate(records) if record["label"] == label),
            key=lambda index: hashlib.sha256(
                f"{sample_spec['seed']}:{records[index]['group']}:{records[index]['serial']}".encode()
            ).hexdigest(),
        )
        count = 0
        for index in candidates:
            group = records[index]["group"]
            if group in selected_groups:
                continue
            selected_indices.append(index)
            selected_groups.add(group)
            count += 1
            if count == 100:
                break
        if count != 100:
            raise TrainingError("Step 4 edit groups cannot be reproduced")
    if len(selected_indices) != sample_spec["rows"] or len(selected_groups) != sample_spec["groups"]:
        raise TrainingError("Step 4 edit sample size or group count differs")

    proposed: dict[str, list[tuple[int, str, list[float]]]] = {name: [] for name in EDIT_NAMES}
    suffix = tldextract.TLDExtract(cache_dir=None, suffix_list_urls=(), fallback_to_snapshot=True,
                                   include_psl_private_domains=False)
    with zipfile.ZipFile(zip_path) as archive:
        for index in selected_indices:
            record = records[index]
            payload = archive.read(f"All_HTML/{record['serial']}.txt")
            if hashlib.sha256(payload).hexdigest() != record["html_sha256"]:
                raise TrainingError("Sample HTML hash differs from frozen matrix")
            html = payload.decode("utf-8")
            baseline, _ = extract_features(record["url"], html, suffix)
            if any(abs(float(baseline[name]) - record["numeric"][feature_names.index(name)]) > 1e-9
                   for name in feature_names):
                raise TrainingError("Sample source-derived features differ from matrix")
            for edit_name in EDIT_NAMES:
                edited = _edit(edit_name, record["url"], html, baseline)
                if edited is None:
                    continue
                edited_url, edited_html = edited
                values, _ = extract_features(edited_url, edited_html, suffix)
                proposed[edit_name].append((index, edited_url, [float(values[name]) for name in feature_names]))
    if any(len(proposed[name]) != step04["edits"][name]["eligible"] for name in EDIT_NAMES):
        raise TrainingError("Replayed edit eligibility differs from Step 4")

    result = {"sample_rows": len(selected_indices), "sample_groups": len(selected_groups),
              "sample_phishing": 100, "sample_benign": 100, "edits": {}}
    for edit_name, examples in proposed.items():
        numeric = np.asarray([item[2] for item in examples], dtype=np.float64)
        urls = [item[1] for item in examples]
        indices = np.asarray([item[0] for item in examples], dtype=np.int64)
        labels = np.asarray([records[index]["label"] for index in indices], dtype=np.int8)
        model_results = {}
        for model_name, model in fitted_models.items():
            X = _url_char_inputs(numeric, urls) if model_name == "url_char_numeric" else numeric
            edited_scores = model.predict_proba(X)[:, 1]
            baseline_scores = development_scores[model_name][indices]
            threshold = model_metrics[model_name]["threshold"]
            positive_before = baseline_scores >= threshold
            positive_after = edited_scores >= threshold
            phishing = labels == 1
            benign = labels == 0
            model_results[model_name] = {
                "eligible_phishing": int(np.count_nonzero(phishing)),
                "initially_detected_phishing": int(np.count_nonzero(phishing & positive_before)),
                "detected_phishing_flipped_negative": int(np.count_nonzero(phishing & positive_before & ~positive_after)),
                "initially_missed_phishing_flipped_positive": int(np.count_nonzero(phishing & ~positive_before & positive_after)),
                "eligible_benign": int(np.count_nonzero(benign)),
                "benign_positive_before": int(np.count_nonzero(benign & positive_before)),
                "benign_positive_after": int(np.count_nonzero(benign & positive_after)),
            }
        result["edits"][edit_name] = {"eligible_rows": len(examples), "models": model_results}
    return result


def train_detectors(config_path: Path, matrix_path: Path, registry_path: Path,
                    step04_aggregate_path: Path, poc_protocol_path: Path,
                    poc_model_dir: Path, raw_dir: Path, output_dir: Path) -> dict:
    config = _load_config(config_path)
    versions = _versions()
    step04 = json.loads(step04_aggregate_path.read_text(encoding="utf-8"))
    registry = json.loads(registry_path.read_text(encoding="utf-8"))
    protocol = json.loads(poc_protocol_path.read_text(encoding="utf-8"))
    matrix_hash, registry_hash = sha256_file(matrix_path), sha256_file(registry_path)
    if (not step04["audit_passed"] or matrix_hash != step04["poc_input_sha256"]["matrix"]
            or registry_hash != step04["poc_input_sha256"]["registry"]):
        raise TrainingError("Step 4 source-derived matrix or registry is not verified")
    if (protocol["protocol_version"] != 2 or protocol["final_access_allowed"] is not False
            or protocol["fit_split"] != "train" or protocol["selection_split"] != "development"
            or protocol["development_fpr_target"] != config["development_fpr_target"]
            or protocol["seed"] != config["seed"] or protocol["models"] != config["reference"]):
        raise TrainingError("Reference model configuration differs from PoC protocol v2")
    feature_names = [item["name"] for item in registry["features"]]
    if len(feature_names) != 12 or len(set(feature_names)) != 12:
        raise TrainingError("Unexpected frozen detector feature registry")
    rows = _read_rows(matrix_path, feature_names)
    X_train = np.asarray(rows["train"]["numeric"], dtype=np.float64)
    X_dev = np.asarray(rows["development"]["numeric"], dtype=np.float64)
    y_train = np.asarray(rows["train"]["labels"], dtype=np.int8)
    y_dev = np.asarray(rows["development"]["labels"], dtype=np.int8)
    output_dir.mkdir(parents=True, exist_ok=False)
    model_dir = output_dir / "models"
    model_dir.mkdir()

    results = {}
    fitted_models = {}
    development_scores = {}
    for name in ("logistic_regression", "gradient_boosting"):
        candidates = []
        for params in _numeric_grid(name, config):
            candidate = _numeric_model(name, params, config)
            _fit(candidate, X_train, y_train)
            scores = candidate.predict_proba(X_dev)[:, 1]
            candidates.append({"params": params,
                               "development_average_precision": float(average_precision_score(y_dev, scores)),
                               "development_roc_auc": float(roc_auc_score(y_dev, scores))})
        best = _select(candidates, name)
        model = _numeric_model(name, best["params"], config)
        _fit(model, X_train, y_train)
        scores = model.predict_proba(X_dev)[:, 1]
        metrics = _metrics(scores, y_dev, config["development_fpr_target"])
        model_path = model_dir / f"{name}.joblib"
        joblib.dump(model, model_path)
        recorded = protocol["frozen_models_and_thresholds"][name]
        original_path = poc_model_dir / f"{name}.joblib"
        original_hash = sha256_file(original_path)
        if original_hash != recorded["model_sha256"]:
            raise TrainingError("Original PoC model binary does not match its frozen hash")
        original = joblib.load(original_path)
        reference_match = {
            "threshold": abs(metrics["threshold"] - recorded["threshold"]) <= 1e-9,
            "recall": abs(metrics["recall"] - recorded["development_recall"]) <= 1e-12,
            "fpr": abs(metrics["fpr"] - recorded["development_achieved_fpr"]) <= 1e-12,
            "train_scores_exact": bool(np.array_equal(model.predict_proba(X_train)[:, 1], original.predict_proba(X_train)[:, 1])),
            "development_scores_exact": bool(np.array_equal(scores, original.predict_proba(X_dev)[:, 1])),
        }
        results[name] = {"selected_params": best["params"], "candidates": candidates,
                         "development": metrics, "model_sha256": sha256_file(model_path),
                         "poc_original_model_sha256": original_hash,
                         "serialized_sha256_equal": sha256_file(model_path) == original_hash,
                         "poc_reference_match": reference_match}
        fitted_models[name] = model
        development_scores[name] = scores
    if not all(all(result["poc_reference_match"].values()) for result in results.values()):
        raise TrainingError("Reference reproduction differs from frozen PoC model or development operating point")

    X_train_joint = _url_char_inputs(X_train, rows["train"]["urls"])
    X_dev_joint = _url_char_inputs(X_dev, rows["development"]["urls"])
    char_config = config["url_char_numeric"]
    transformer = ColumnTransformer(
        [("numeric", StandardScaler(), list(range(len(feature_names)))),
         ("url_chars", TfidfVectorizer(analyzer="char", ngram_range=tuple(char_config["ngram_range"]),
                                       min_df=char_config["min_df"], max_features=char_config["max_features"],
                                       sublinear_tf=char_config["sublinear_tf"]), len(feature_names))],
        sparse_threshold=1.0,
    )
    transformed_train = transformer.fit_transform(X_train_joint, y_train)
    transformed_dev = transformer.transform(X_dev_joint)
    candidates = []
    for C in char_config["C"]:
        candidate = LogisticRegression(C=C, solver=char_config["solver"],
                                       max_iter=char_config["max_iter"], random_state=config["seed"])
        _fit(candidate, transformed_train, y_train)
        scores = candidate.predict_proba(transformed_dev)[:, 1]
        candidates.append({"params": {"C": C},
                           "development_average_precision": float(average_precision_score(y_dev, scores)),
                           "development_roc_auc": float(roc_auc_score(y_dev, scores))})
    best = _select(candidates, "url_char_numeric")
    selected = LogisticRegression(C=best["params"]["C"], solver=char_config["solver"],
                                  max_iter=char_config["max_iter"], random_state=config["seed"])
    _fit(selected, transformed_train, y_train)
    model = Pipeline([("features", transformer), ("classifier", selected)])
    scores = model.predict_proba(X_dev_joint)[:, 1]
    metrics = _metrics(scores, y_dev, config["development_fpr_target"])
    model_path = model_dir / "url_char_numeric.joblib"
    joblib.dump(model, model_path)
    reference = results["gradient_boosting"]["development"]
    gate = config["stronger_gate"]
    stronger_passed = (metrics["recall"] >= reference["recall"] + gate["minimum_recall_gain_at_target_fpr"]
                       and metrics["average_precision"] >= reference["average_precision"] + gate["minimum_average_precision_gain"])
    results["url_char_numeric"] = {
        "selected_params": best["params"], "candidates": candidates,
        "representation": {"numeric_features": feature_names, "url_char_ngrams": char_config["ngram_range"],
                           "learned_url_vocabulary_size": len(transformer.named_transformers_["url_chars"].vocabulary_),
                           "transformed_columns": int(transformed_train.shape[1]),
                           "train_nonzero_entries": int(transformed_train.nnz),
                           "train_sparse": True},
        "development": metrics, "model_sha256": sha256_file(model_path),
        "stronger_gate_passed": bool(stronger_passed),
        "recall_gain_over_reference_boosting": metrics["recall"] - reference["recall"],
        "average_precision_gain_over_reference_boosting": metrics["average_precision"] - reference["average_precision"],
    }
    fitted_models["url_char_numeric"] = model
    development_scores["url_char_numeric"] = scores
    edit_sensitivity = _edit_sensitivity(
        raw_dir, step04, rows["development"], feature_names, fitted_models,
        development_scores, {name: item["development"] for name, item in results.items()},
    )
    return {
        "schema_version": 1, "dataset": "CompPhish v4",
        "scope": "original group-separated train/development primary rows only; method validation and final untouched",
        "versions": versions,
        "input_sha256": {"config": sha256_file(config_path), "matrix": matrix_hash,
                         "registry": registry_hash, "step04_aggregate": sha256_file(step04_aggregate_path),
                         "poc_protocol_v2": sha256_file(poc_protocol_path),
                         "raw_html_zip": step04["source_sha256"]["All_HTML.zip"],
                         "poc_logistic_model": results["logistic_regression"]["poc_original_model_sha256"],
                         "poc_boosting_model": results["gradient_boosting"]["poc_original_model_sha256"]},
        "selection_metric": config["selection_metric"],
        "development_fpr_target": config["development_fpr_target"],
        "train": {"rows": len(y_train), "groups": len(rows["train"]["groups"]),
                  "benign": int(np.count_nonzero(y_train == 0)), "phishing": int(np.count_nonzero(y_train == 1))},
        "development": {"rows": len(y_dev), "groups": len(rows["development"]["groups"]),
                        "benign": int(np.count_nonzero(y_dev == 0)), "phishing": int(np.count_nonzero(y_dev == 1))},
        "group_overlap": 0,
        "models": results,
        "source_edit_sensitivity": edit_sensitivity,
        "stronger_gate": gate,
        "stronger_gate_passed": bool(stronger_passed),
        "source_shortcut_limit": "Class-specific acquisition sources have no row-level source labels; this train/development comparison cannot establish source-independent generalization.",
        "method_validation_evaluated": False, "final_evaluated": False,
    }
