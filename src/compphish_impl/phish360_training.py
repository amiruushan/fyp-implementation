"""Train Phish360 detectors on source-derived train/development rows only.

The fitted binaries, source-feature cache, and row predictions remain private.
No held-out URL/HTML is converted to features or scored.
"""

from __future__ import annotations

import hashlib
import importlib.metadata
import json
import math
import platform
import warnings
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import urlsplit

import joblib
import numpy as np
from sklearn.compose import ColumnTransformer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from bs4 import XMLParsedAsHTMLWarning

from .detector_training import (_fit, _metrics, _numeric_grid, _numeric_model,
                                _select, _url_char_inputs)
from .feature_edit_audit import extract_features
from .provenance import sha256_file


class Phish360TrainingError(ValueError):
    """A training input, protocol, or fit invariant failed."""


FEATURE_NAMES = (
    "url_length", "no_of_slashes_inpath", "num_query_params", "numeric_proportion",
    "hostname_digit_ratio", "url_entropy", "has_embedded_url", "uses_https",
    "no_of_forms", "no_of_images", "has_missing_title", "has_inline_event_handlers",
)

PINNED = {"python": "3.14.5", "scikit-learn": "1.8.0", "numpy": "2.4.4",
          "scipy": "1.17.1", "joblib": "1.5.3", "pyarrow": "23.0.1",
          "beautifulsoup4": "4.13.4", "tldextract": "5.2.0"}


def _versions() -> dict[str, str]:
    actual = {"python": platform.python_version(),
              **{name: importlib.metadata.version(name) for name in PINNED if name != "python"}}
    if actual != PINNED:
        raise Phish360TrainingError(f"Training dependency versions differ: {actual}")
    return actual


def _validate_config(config: dict) -> None:
    if (config.get("schema_version") != 1 or config.get("dataset") != "Phish360"
            or config.get("fit_split") != "train"
            or config.get("selection_split") != "development"
            or config.get("held_out_scoring_allowed") is not False
            or config.get("source_columns_read") != ["Class", "URL", "full_html"]
            or config.get("numeric_feature_whitelist") != list(FEATURE_NAMES)
            or config.get("selection_metric") != "development_average_precision"
            or config.get("development_fpr_target") != .02
            or config.get("group_bootstrap_replicates") != 1000
            or config.get("seed") != 20261215):
        raise Phish360TrainingError("Unexpected Phish360 training protocol")
    if config.get("reference") != {
        "logistic_regression": {"C": [.01, .1, 1., 10.], "penalty": "l2", "solver": "lbfgs",
                                "max_iter": 2000, "standardize_train_only": True},
        "gradient_boosting": {"max_depth": [1, 2, 3], "n_estimators": [100, 200],
                              "learning_rate": .05, "min_samples_leaf": 20, "subsample": 1.},
    } or config.get("url_char_numeric") != {
        "analyzer": "char", "ngram_range": [3, 5], "min_df": 2,
        "max_features": 50000, "sublinear_tf": True,
        "classifier": "logistic_regression", "solver": "liblinear",
        "C": [.1, 1., 10.], "max_iter": 2000,
    } or config.get("gates") != {
        "minimum_reference_recall_at_target_fpr": .5,
        "minimum_detected_phishing_groups": 200,
        "stronger_relative_to": "gradient_boosting",
        "minimum_stronger_recall_gain": .03,
        "minimum_stronger_average_precision_gain": 0.,
    }:
        raise Phish360TrainingError("Unexpected model grid or feasibility gates")


def _group_intervals(labels: np.ndarray, scores: np.ndarray, groups: list[str],
                     threshold: float, seed: int, replicates: int) -> dict[str, list[float]]:
    by_group: dict[str, Counter] = defaultdict(Counter)
    for label, score, group in zip(labels, scores, groups):
        counts = by_group[group]
        counts["benign"] += label == 0
        counts["phishing"] += label == 1
        counts["fp"] += label == 0 and score >= threshold
        counts["tp"] += label == 1 and score >= threshold
    matrix = np.asarray([[c["benign"], c["phishing"], c["fp"], c["tp"]]
                         for c in by_group.values()], dtype=np.int64)
    rng = np.random.default_rng(seed)
    fpr, recall = [], []
    for _ in range(replicates):
        picked = rng.integers(0, len(matrix), size=len(matrix))
        benign, phishing, fp, tp = matrix[picked].sum(axis=0)
        if benign and phishing:
            fpr.append(fp / benign)
            recall.append(tp / phishing)
    if len(fpr) != replicates:
        raise Phish360TrainingError("Bootstrap lacked one or both classes")
    return {"fpr_group_bootstrap_95": [float(x) for x in np.quantile(fpr, [.025, .975])],
            "recall_group_bootstrap_95": [float(x) for x in np.quantile(recall, [.025, .975])]}


def _scheme_metrics(labels: np.ndarray, scores: np.ndarray, urls: list[str], threshold: float) -> dict:
    result = {}
    for scheme in ("http", "https"):
        mask = np.asarray([urlsplit(url).scheme.lower() == scheme for url in urls], dtype=bool)
        benign, phishing = mask & (labels == 0), mask & (labels == 1)
        predicted = scores >= threshold
        bn, pn = int(benign.sum()), int(phishing.sum())
        result[scheme] = {"benign": bn, "phishing": pn,
                          "false_positives": int((benign & predicted).sum()),
                          "true_positives": int((phishing & predicted).sum()),
                          "fpr": float((benign & predicted).sum() / bn) if bn else None,
                          "recall": float((phishing & predicted).sum() / pn) if pn else None}
    return result


def _paired_recall_comparison(labels: np.ndarray, groups: list[str],
                              stronger_scores: np.ndarray, stronger_threshold: float,
                              reference_scores: np.ndarray, reference_threshold: float,
                              seed: int, replicates: int) -> dict:
    phishing = labels == 1
    stronger_hit = stronger_scores >= stronger_threshold
    reference_hit = reference_scores >= reference_threshold
    by_group: dict[str, Counter] = defaultdict(Counter)
    for label, group, one, two in zip(labels, groups, stronger_hit, reference_hit):
        if label == 1:
            by_group[group]["phishing"] += 1
            by_group[group]["stronger_tp"] += bool(one)
            by_group[group]["reference_tp"] += bool(two)
    # Include groups without phishing so the bootstrap follows the complete
    # development group sampling design.
    for group in groups:
        by_group[group]
    matrix = np.asarray([[count["phishing"], count["stronger_tp"], count["reference_tp"]]
                         for count in by_group.values()], dtype=np.int64)
    rng = np.random.default_rng(seed)
    differences = []
    for _ in range(replicates):
        picked = rng.integers(0, len(matrix), size=len(matrix))
        total, stronger_tp, reference_tp = matrix[picked].sum(axis=0)
        if not total:
            raise Phish360TrainingError("Paired bootstrap draw has no phishing starts")
        differences.append((stronger_tp - reference_tp) / total)
    return {
        "phishing_rows": int(phishing.sum()),
        "both_detected": int(np.count_nonzero(phishing & stronger_hit & reference_hit)),
        "stronger_only_detected": int(np.count_nonzero(phishing & stronger_hit & ~reference_hit)),
        "reference_only_detected": int(np.count_nonzero(phishing & ~stronger_hit & reference_hit)),
        "neither_detected": int(np.count_nonzero(phishing & ~stronger_hit & ~reference_hit)),
        "recall_gain": float((np.count_nonzero(phishing & stronger_hit)
                              - np.count_nonzero(phishing & reference_hit)) / phishing.sum()),
        "recall_gain_group_bootstrap_95": [float(x) for x in np.quantile(differences, [.025, .975])],
        "bootstrap_replicates": replicates,
        "development_selected_descriptive_only": True,
    }


def _read_sources(config: dict, membership: list[dict], paths: dict[str, Path],
                  intake: dict, cohort: dict) -> dict[str, dict]:
    import pyarrow.parquet as pq
    import tldextract

    assigned = {row["row_id"]: row for row in membership}
    if len(assigned) != len(membership) or len(assigned) != cohort["rows_total"]:
        raise Phish360TrainingError("Duplicate or missing membership rows")
    suffix = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None,
                                   include_psl_private_domains=False)
    splits = {name: {"numeric": [], "urls": [], "labels": [], "groups": [],
                     "row_ids": [], "html_sha256": [], "xml_parser_warning_rows": 0}
              for name in ("train", "development")}
    for label, path in paths.items():
        parquet = pq.ParquetFile(path)
        if parquet.metadata.num_rows != intake["files"][label]["rows"]:
            raise Phish360TrainingError("Parquet row count differs from intake")
        if not set(config["source_columns_read"]) <= set(parquet.schema_arrow.names):
            raise Phish360TrainingError("Required source columns missing")
        index = 0
        for batch in parquet.iter_batches(batch_size=32, columns=config["source_columns_read"]):
            data = batch.to_pydict()
            for source_label, url, html in zip(*(data[name] for name in config["source_columns_read"])):
                row_id = f"{label}:{index}"
                row = assigned.get(row_id)
                index += 1
                if row is None or row["label"] != label:
                    raise Phish360TrainingError("Source row differs from v2 membership")
                split = row["partition"]
                if split not in splits:
                    continue
                if source_label != label or not isinstance(url, str) or not isinstance(html, str):
                    raise Phish360TrainingError("Missing or changed source in retained row")
                try:
                    with warnings.catch_warnings(record=True) as observed:
                        warnings.simplefilter("always", XMLParsedAsHTMLWarning)
                        features, _ = extract_features(url, html, suffix)
                except (ValueError, TypeError) as exc:
                    raise Phish360TrainingError(f"Source feature extraction failed for {row_id}") from exc
                values = [float(features[name]) for name in FEATURE_NAMES]
                if not all(math.isfinite(value) for value in values):
                    raise Phish360TrainingError("Non-finite source feature")
                target = splits[split]
                target["xml_parser_warning_rows"] += any(
                    issubclass(item.category, XMLParsedAsHTMLWarning) for item in observed)
                target["numeric"].append(values)
                target["urls"].append(url)
                target["labels"].append(int(label == "phish"))
                target["groups"].append(row["group_id"])
                target["row_ids"].append(row_id)
                target["html_sha256"].append(hashlib.sha256(html.encode("utf-8")).hexdigest())
        if index != parquet.metadata.num_rows:
            raise Phish360TrainingError("Source row iteration differs from intake")
    for split, rows in splits.items():
        expected = cohort["partition_rows"][split]
        if Counter("phish" if y else "legit" for y in rows["labels"]) != Counter(expected):
            raise Phish360TrainingError("Feature population differs from v2 cohort")
    if set(splits["train"]["groups"]) & set(splits["development"]["groups"]):
        raise Phish360TrainingError("Connected groups cross training and development")
    return splits


def train_phish360_detectors(config_path: Path, intake_path: Path, cohort_path: Path,
                            membership_path: Path, registry_path: Path,
                            legit_path: Path, phish_path: Path, output_dir: Path) -> dict:
    """Fit three fixed families; select by development AP and threshold at 2% FPR."""
    import pyarrow  # noqa: F401 - import/version gate before any data read

    config = json.loads(config_path.read_text(encoding="utf-8"))
    _validate_config(config)
    versions = _versions()
    if (sha256_file(membership_path) != config["membership_sha256"] or
            sha256_file(cohort_path) != config["cohort_aggregate_sha256"] or
            sha256_file(registry_path) != config["poc_registry_sha256"]):
        raise Phish360TrainingError("Frozen cohort or feature registry hash differs")
    registry = json.loads(registry_path.read_text(encoding="utf-8"))
    if [item["name"] for item in registry["features"]] != list(FEATURE_NAMES):
        raise Phish360TrainingError("Frozen feature order differs")
    intake = json.loads(intake_path.read_text(encoding="utf-8"))
    cohort = json.loads(cohort_path.read_text(encoding="utf-8"))
    if cohort.get("schema_version") != 2 or cohort["private_membership_sha256"] != config["membership_sha256"]:
        raise Phish360TrainingError("Unexpected v2 cohort")
    paths = {"legit": legit_path, "phish": phish_path}
    hashes = {name: sha256_file(path) for name, path in paths.items()}
    if any(hashes[name] != intake["files"][name]["sha256"] for name in paths):
        raise Phish360TrainingError("Phish360 archive differs from intake")
    with membership_path.open(encoding="utf-8") as stream:
        membership = [json.loads(line) for line in stream]
    rows = _read_sources(config, membership, paths, intake, cohort)
    X_train = np.asarray(rows["train"]["numeric"], dtype=np.float64)
    X_dev = np.asarray(rows["development"]["numeric"], dtype=np.float64)
    y_train = np.asarray(rows["train"]["labels"], dtype=np.int8)
    y_dev = np.asarray(rows["development"]["labels"], dtype=np.int8)
    if len(np.unique(y_train)) != 2 or len(np.unique(y_dev)) != 2:
        raise Phish360TrainingError("Train or development is missing a class")
    output_dir.mkdir(parents=True, exist_ok=False)
    models_dir = output_dir / "models"
    models_dir.mkdir()
    feature_path = output_dir / "private_train_dev_features.jsonl"
    with feature_path.open("x", encoding="utf-8") as stream:
        for split in ("train", "development"):
            source = rows[split]
            for i, row_id in enumerate(source["row_ids"]):
                stream.write(json.dumps({"row_id": row_id, "group_id": source["groups"][i],
                    "partition": split, "label": source["labels"][i],
                    "url": source["urls"][i], "html_sha256": source["html_sha256"][i],
                    "numeric_features": source["numeric"][i]}, sort_keys=True,
                    separators=(",", ":")) + "\n")

    results = {}
    fitted = {}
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
        selected = _select(candidates, name)
        model = _numeric_model(name, selected["params"], config)
        _fit(model, X_train, y_train)
        scores = model.predict_proba(X_dev)[:, 1]
        metrics = _metrics(scores, y_dev, config["development_fpr_target"])
        metrics.update(_group_intervals(y_dev, scores, rows["development"]["groups"],
                                        metrics["threshold"], config["seed"],
                                        config["group_bootstrap_replicates"]))
        metrics["detected_phishing_groups"] = len({group for group, label, score in
            zip(rows["development"]["groups"], y_dev, scores)
            if label == 1 and score >= metrics["threshold"]})
        metrics["by_url_scheme"] = _scheme_metrics(y_dev, scores, rows["development"]["urls"],
                                                   metrics["threshold"])
        model_path = models_dir / f"{name}.joblib"
        joblib.dump(model, model_path)
        results[name] = {"selected_params": selected["params"], "candidates": candidates,
                         "train_average_precision": float(average_precision_score(y_train, model.predict_proba(X_train)[:, 1])),
                         "development": metrics, "model_sha256": sha256_file(model_path)}
        fitted[name] = model
        development_scores[name] = scores

    char = config["url_char_numeric"]
    transformer = ColumnTransformer([
        ("numeric", StandardScaler(), list(range(len(FEATURE_NAMES)))),
        ("url_chars", TfidfVectorizer(analyzer="char", ngram_range=tuple(char["ngram_range"]),
                                     min_df=char["min_df"], max_features=char["max_features"],
                                     sublinear_tf=char["sublinear_tf"]), len(FEATURE_NAMES))],
        sparse_threshold=1.0)
    train_joint = _url_char_inputs(X_train, rows["train"]["urls"])
    dev_joint = _url_char_inputs(X_dev, rows["development"]["urls"])
    transformed_train = transformer.fit_transform(train_joint, y_train)
    transformed_dev = transformer.transform(dev_joint)
    candidates = []
    for C in char["C"]:
        candidate = LogisticRegression(C=C, solver=char["solver"],
                                       max_iter=char["max_iter"], random_state=config["seed"])
        _fit(candidate, transformed_train, y_train)
        scores = candidate.predict_proba(transformed_dev)[:, 1]
        candidates.append({"params": {"C": C},
                           "development_average_precision": float(average_precision_score(y_dev, scores)),
                           "development_roc_auc": float(roc_auc_score(y_dev, scores))})
    selected = _select(candidates, "url_char_numeric")
    classifier = LogisticRegression(C=selected["params"]["C"], solver=char["solver"],
                                    max_iter=char["max_iter"], random_state=config["seed"])
    _fit(classifier, transformed_train, y_train)
    model = Pipeline([("features", transformer), ("classifier", classifier)])
    scores = model.predict_proba(dev_joint)[:, 1]
    metrics = _metrics(scores, y_dev, config["development_fpr_target"])
    metrics.update(_group_intervals(y_dev, scores, rows["development"]["groups"],
                                    metrics["threshold"], config["seed"],
                                    config["group_bootstrap_replicates"]))
    metrics["detected_phishing_groups"] = len({group for group, label, score in
        zip(rows["development"]["groups"], y_dev, scores)
        if label == 1 and score >= metrics["threshold"]})
    metrics["by_url_scheme"] = _scheme_metrics(y_dev, scores, rows["development"]["urls"],
                                               metrics["threshold"])
    model_path = models_dir / "url_char_numeric.joblib"
    joblib.dump(model, model_path)
    results["url_char_numeric"] = {"selected_params": selected["params"], "candidates": candidates,
        "representation": {"numeric_features": list(FEATURE_NAMES),
                           "url_char_ngrams": char["ngram_range"],
                           "learned_url_vocabulary_size": len(transformer.named_transformers_["url_chars"].vocabulary_),
                           "transformed_columns": int(transformed_train.shape[1])},
        "train_average_precision": float(average_precision_score(y_train, model.predict_proba(train_joint)[:, 1])),
        "development": metrics, "model_sha256": sha256_file(model_path)}
    fitted["url_char_numeric"] = model
    development_scores["url_char_numeric"] = scores

    score_path = output_dir / "private_development_scores.jsonl"
    with score_path.open("x", encoding="utf-8") as stream:
        for i, row_id in enumerate(rows["development"]["row_ids"]):
            stream.write(json.dumps({"row_id": row_id,
                "group_id": rows["development"]["groups"][i], "label": int(y_dev[i]),
                "scores": {name: float(value[i]) for name, value in development_scores.items()}},
                sort_keys=True, separators=(",", ":")) + "\n")
    gate = config["gates"]
    reference = results["gradient_boosting"]["development"]
    stronger = results["url_char_numeric"]["development"]
    reference_gate = (reference["recall"] >= gate["minimum_reference_recall_at_target_fpr"]
                      and reference["detected_phishing_groups"] >= gate["minimum_detected_phishing_groups"])
    stronger_gate = (stronger["recall"] >= reference["recall"] + gate["minimum_stronger_recall_gain"]
                     and stronger["average_precision"] >= reference["average_precision"] + gate["minimum_stronger_average_precision_gain"])
    paired = _paired_recall_comparison(y_dev, rows["development"]["groups"],
        development_scores["url_char_numeric"], stronger["threshold"],
        development_scores["gradient_boosting"], reference["threshold"],
        config["seed"], config["group_bootstrap_replicates"])
    return {"schema_version": 1, "dataset": "Phish360", "scope": "v2 train/development only",
        "versions": versions,
        "input_sha256": {"config": sha256_file(config_path), "intake": sha256_file(intake_path),
                         "cohort_aggregate": sha256_file(cohort_path),
                         "membership": sha256_file(membership_path),
                         "poc_registry": sha256_file(registry_path), **hashes},
        "source_columns_read": config["source_columns_read"],
        "feature_whitelist": list(FEATURE_NAMES),
        "forbidden_collection_metadata_used": False,
        "private_feature_cache_sha256": sha256_file(feature_path),
        "private_development_scores_sha256": sha256_file(score_path),
        "train": {"rows": len(y_train), "groups": len(set(rows["train"]["groups"])),
                  "benign": int((y_train == 0).sum()), "phishing": int((y_train == 1).sum()),
                  "xml_parser_warning_rows": rows["train"]["xml_parser_warning_rows"]},
        "development": {"rows": len(y_dev), "groups": len(set(rows["development"]["groups"])),
                        "benign": int((y_dev == 0).sum()), "phishing": int((y_dev == 1).sum()),
                        "xml_parser_warning_rows": rows["development"]["xml_parser_warning_rows"]},
        "group_overlap": 0, "models": results, "gates": gate,
        "paired_stronger_vs_boosting_development": paired,
        "reference_gate_passed": bool(reference_gate), "stronger_gate_passed": bool(stronger_gate),
        "detector_development_gate_passed": bool(reference_gate and stronger_gate),
        "held_out_rows_feature_extracted": 0, "held_out_rows_scored": 0,
        "attack_outcomes_computed": False,
        "source_shortcut_limit": "Row-level source feed and collection dates unavailable; within-archive only. Folder metadata is label-coded and excluded."}
