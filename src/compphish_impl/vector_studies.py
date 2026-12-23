"""Step 19: the two CompPhish v4 matched cue studies on abstract feature vectors.

``first_available`` compares a model-selected cue (M) with the first available
cue (S) of a preassigned feature family. ``random_distinct`` compares M with a
seeded random cue (R) that is always different from M, on detectors refitted
under the newer group split.

A candidate is a feature vector, not a URL or page. Detector scores choose M
and are reduced to binary verdicts before the simulated search sees them. Both
evaluation partitions were opened by earlier work, so a run of this module is
a rerun and not a new confirmation.
"""

from __future__ import annotations

import csv
import hashlib
import json
import math
import random
from collections import Counter, defaultdict
from collections.abc import Callable, Iterator
from itertools import combinations, islice, product
from pathlib import Path

import joblib
import numpy as np
from sklearn.metrics import average_precision_score, roc_auc_score

from .detector_training import _fit, _metrics, _numeric_model, _versions
from .provenance import sha256_file


class VectorStudyError(ValueError):
    """A protocol, input, or pairing invariant failed."""


MODELS = ("logistic_regression", "gradient_boosting")
CONFIG_SHA256 = "ec10b58f8bc8a061065a028a5711c79885f2b1ca07b1e17a0c11230a70733125"
SPLIT_NAMES = {
    "original": {"train": "train", "development": "development", "final": "evaluation"},
    "newer": {"train": "train", "development": "development", "test": "evaluation"},
}


def load_config(path: Path) -> dict:
    if sha256_file(path) != CONFIG_SHA256:
        raise VectorStudyError("Configuration differs from the reviewed Step 19 protocol")
    return json.loads(path.read_text(encoding="utf-8"))


def _seeded_int(*parts: object) -> int:
    return int(hashlib.sha256(":".join(map(str, parts)).encode()).hexdigest(), 16)


# --- Inputs -----------------------------------------------------------------

def read_matrix(path: Path, names: list[str]) -> list[dict]:
    """Return every primary row with its original split and connected group."""
    records, serials = [], set()
    with path.open(newline="", encoding="utf-8") as stream:
        for row in csv.DictReader(stream):
            if row["included_primary"] != "1":
                continue
            values = [float(row[name]) for name in names]
            if (row["serial_number"] in serials or row["label"] not in {"0", "1"}
                    or not all(math.isfinite(value) for value in values)):
                raise VectorStudyError("Duplicate, unlabeled, or non-finite matrix row")
            serials.add(row["serial_number"])
            records.append({"serial": row["serial_number"], "group": row["group_id"],
                            "label": int(row["label"]), "split": row["split"], "x": values})
    return records


def newer_assignment(path: Path, records: list[dict]) -> dict[str, str]:
    by_serial = {record["serial"]: record for record in records}
    assignment = {}
    with path.open(newline="", encoding="utf-8") as stream:
        for row in csv.DictReader(stream):
            record = by_serial.get(row["serial_number"])
            if (record is None or row["serial_number"] in assignment
                    or row["group_id"] != record["group"] or int(row["label"]) != record["label"]):
                raise VectorStudyError("Newer split does not match the feature matrix")
            if row["new_split"] == "test" and record["split"] != "train":
                raise VectorStudyError("Newer test row was not in the original training split")
            assignment[row["serial_number"]] = row["new_split"]
    if set(assignment) != set(by_serial):
        raise VectorStudyError("Newer split does not cover every primary row")
    return assignment


def partition(records: list[dict], assignment: dict[str, str], roles: dict[str, str],
              expected: dict[str, int]) -> dict[str, dict]:
    parts: dict[str, list[dict]] = {role: [] for role in roles.values()}
    group_split: dict[str, str] = {}
    for record in records:
        split = assignment[record["serial"]]
        if group_split.setdefault(record["group"], split) != split:
            raise VectorStudyError("A connected group crosses partitions")
        if split in roles:
            parts[roles[split]].append(record)
    if {role: len(rows) for role, rows in parts.items()} != expected:
        raise VectorStudyError("Unexpected partition row counts")
    return {role: {"records": rows,
                   "X": np.asarray([row["x"] for row in rows], dtype=float),
                   "y": np.asarray([row["label"] for row in rows], dtype=np.int8)}
            for role, rows in parts.items()}


# --- Candidate grammar and cues ---------------------------------------------

def reference_values(train: np.ndarray, features: list[dict]) -> np.ndarray:
    """Training median for numeric features, training mode for binary ones."""
    return np.asarray([float(np.argmax(np.bincount(train[:, j].astype(int), minlength=2)))
                       if feature["kind"] == "binary" else float(np.median(train[:, j]))
                       for j, feature in enumerate(features)])


def candidate_endpoints(train: np.ndarray, features: list[dict],
                        quantiles: list[float]) -> list[tuple[float, ...]]:
    """Numeric endpoints in low-then-high order; binary features are toggled."""
    result = []
    for j, feature in enumerate(features):
        if feature["kind"] == "binary":
            result.append((0.0, 1.0))
            continue
        low, high = (float(value) for value in np.quantile(train[:, j], quantiles))
        if feature["kind"] == "integer":
            low, high = float(math.ceil(low)), float(math.floor(high))
        result.append((low, high) if low < high else (low,) if low == high else ())
    return result


def available_values(x: np.ndarray, endpoints: list[tuple[float, ...]]) -> list[tuple[float, ...]]:
    return [tuple(value for value in values if value != x[j]) for j, values in enumerate(endpoints)]


def candidate_edits(values: list[tuple[float, ...]], cue: int | None,
                    max_coordinates: int) -> Iterator[tuple[tuple[int, float], ...]]:
    """Yield edits of the original vector, smaller changes first and the cue first."""
    order = [j for j, options in enumerate(values) if options]
    if cue is not None:
        if cue not in order:
            raise VectorStudyError("The disclosed cue has no candidate value")
        order.remove(cue)
        order.insert(0, cue)
    for size in range(1, max_coordinates + 1):
        for chosen in combinations(order, size):
            for new_values in product(*(values[j] for j in chosen)):
                yield tuple(zip(chosen, new_values))


def assigned_family(serial: str, seed: int, features: list[dict]) -> list[int]:
    """Hash a row serial to one family, without using any model output."""
    families = sorted({feature["family"] for feature in features})
    family = families[_seeded_int(seed, serial) % len(families)]
    return [j for j, feature in enumerate(features) if feature["family"] == family]


def score_reductions(score: Callable[[np.ndarray], np.ndarray], X: np.ndarray,
                     references: np.ndarray) -> np.ndarray:
    """d_ij = p(x_i) - p(x_i with feature j set to its training reference)."""
    baseline = score(X)
    result = np.empty_like(X)
    for j, reference in enumerate(references):
        changed = X.copy()
        changed[:, j] = reference
        result[:, j] = baseline - score(changed)
    return result


def model_cue(pool: list[int], x: np.ndarray, reductions: np.ndarray,
              references: np.ndarray, minimum: float) -> int | None:
    eligible = [j for j in pool if x[j] != references[j] and reductions[j] > minimum]
    return max(eligible, key=lambda j: (reductions[j], -j)) if eligible else None


def choose_cues(study: str, spec: dict, serial: str, x: np.ndarray, reductions: np.ndarray,
                references: np.ndarray, values: list[tuple[float, ...]],
                features: list[dict], minimum: float) -> tuple[dict[str, int | None], bool]:
    """Return the cue of every arm and whether the start is matched-eligible."""
    family = [j for j in assigned_family(serial, spec["family_seed"], features) if values[j]]
    first = family[0] if family else None
    if study == "first_available":
        everywhere = [j for j in range(len(features)) if values[j]]
        model = model_cue([j for j in family if j != first], x, reductions, references, minimum)
        cues = {"V": None, "S": first, "M": model,
                "M_global": model_cue(everywhere, x, reductions, references, minimum)}
        return cues, model is not None
    model = model_cue(family, x, reductions, references, minimum)
    others = [j for j in family if j != model]
    if model is None or not others:
        return {"F": first, "R": None, "M": model}, False
    chooser = random.Random(_seeded_int(spec["random_cue_seed"], "random_cue", serial))
    return {"F": first, "R": chooser.choice(others), "M": model}, True


# --- Search -----------------------------------------------------------------

def run_search(edits: list, oracle: Callable[[tuple], bool], budget: int) -> tuple[bool, int]:
    """Submit edits in order; the initial positive verdict is the first query."""
    queries = 1
    for edit in edits:
        if queries == budget:
            break
        verdict = oracle(edit)
        if type(verdict) is not bool:
            raise TypeError("Oracle must return a binary verdict, never a score")
        queries += 1
        if not verdict:
            return True, queries
    return False, queries


def _verdicts(score: Callable[[np.ndarray], np.ndarray], threshold: float, X: np.ndarray,
              edits: set[tuple[int, tuple]]) -> dict[tuple[int, tuple], bool]:
    """Score every distinct edited vector in one batch and keep only the verdict."""
    keys = sorted(edits)
    if not keys:
        return {}
    vectors = X[[index for index, _ in keys]].copy()
    for vector, (_, edit) in zip(vectors, keys):
        for j, value in edit:
            vector[j] = value
    return {key: bool(value >= threshold) for key, value in zip(keys, score(vectors))}


def grouped_interval(differences: dict[str, list[int]], seed: int, replicates: int,
                     quantiles: list[float]) -> list[float]:
    """Percentile interval over whole connected groups, keeping row multiplicity."""
    names = sorted(differences)
    if not names:
        raise VectorStudyError("No matched connected groups")
    sums = np.array([sum(differences[name]) for name in names])
    sizes = np.array([len(differences[name]) for name in names])
    draws = np.random.default_rng(seed).integers(0, len(names), size=(replicates, len(names)))
    estimates = sums[draws].sum(axis=1) / sizes[draws].sum(axis=1)
    return [float(value) for value in np.quantile(estimates, quantiles)]


def paired_contrast(rows: list[dict], arm: str, comparator: str, cell: str) -> dict:
    counts = Counter((row["arms"][arm]["cells"][cell][0], row["arms"][comparator]["cells"][cell][0])
                     for row in rows)
    result = {"both": counts[True, True], f"{arm}_only": counts[True, False],
              f"{comparator}_only": counts[False, True], "neither": counts[False, False]}
    result["difference_points"] = (100 * (counts[True, False] - counts[False, True]) / len(rows)
                                   if rows else None)
    return result


def _arm_cells(rows: list[dict], arms: list[str], cells: list[str]) -> dict:
    result: dict = {}
    for arm in arms:
        result[arm] = {}
        for cell in cells:
            outcomes = [row["arms"][arm]["cells"][cell] for row in rows]
            result[arm][cell] = {
                "successes": sum(success for success, _ in outcomes),
                "queries_total": sum(queries for _, queries in outcomes),
                "rate_percent": 100 * sum(s for s, _ in outcomes) / len(rows) if rows else None,
                "mean_queries": sum(q for _, q in outcomes) / len(rows) if rows else None,
            }
    return result


def fixed_threshold_metrics(scores: np.ndarray, labels: np.ndarray, threshold: float) -> dict:
    positive = scores >= threshold
    tp = int(np.count_nonzero(positive & (labels == 1)))
    fp = int(np.count_nonzero(positive & (labels == 0)))
    phishing, benign = int(np.count_nonzero(labels == 1)), int(np.count_nonzero(labels == 0))
    return {"threshold": threshold, "phishing": phishing, "benign": benign,
            "true_positives": tp, "false_positives": fp,
            "recall": tp / phishing, "fpr": fp / benign,
            "precision": tp / (tp + fp) if tp + fp else 0.0,
            "roc_auc": float(roc_auc_score(labels, scores)),
            "average_precision": float(average_precision_score(labels, scores))}


# --- Study runner -----------------------------------------------------------

def evaluate_study(study: str, model_name: str, model, threshold: float, parts: dict,
                   config: dict) -> tuple[dict, list[dict]]:
    spec, features = config["studies"][study], config["features"]
    primary = config["primary_cell"]
    primary_cell = f"{primary['changed_coordinates']}x{primary['total_queries']}"
    caps, budgets = config["changed_coordinate_caps"], config["total_query_caps_including_initial"]
    cells = [f"{cap}x{budget}" for cap in caps for budget in budgets]

    def score(X: np.ndarray) -> np.ndarray:
        values = model.predict_proba(X)[:, 1]
        if not np.isfinite(values).all():
            raise VectorStudyError("Detector produced non-finite scores")
        return values

    references = reference_values(parts["train"]["X"], features)
    endpoints = candidate_endpoints(parts["train"]["X"], features,
                                    config["candidate_grammar"]["numeric_quantiles"])
    evaluation = parts["evaluation"]
    scores = score(evaluation["X"])
    detected = np.flatnonzero((evaluation["y"] == 1) & (scores >= threshold))
    if not len(detected):
        raise VectorStudyError("No detected phishing starts")
    X = evaluation["X"][detected]
    reductions = score_reductions(score, X, references)

    # Cues and eligibility are complete before any candidate verdict is computed.
    planned, needed = [], set()
    for i, index in enumerate(detected):
        record = evaluation["records"][int(index)]
        values = available_values(X[i], endpoints)
        cues, matched = choose_cues(study, spec, record["serial"], X[i], reductions[i],
                                    references, values, features,
                                    config["minimum_positive_score_reduction"])
        edits = {cue: {cap: list(islice(candidate_edits(values, cue, cap), max(budgets) - 1))
                       for cap in caps} for cue in set(cues.values())}
        needed.update((i, edit) for by_cap in edits.values() for items in by_cap.values()
                      for edit in items)
        planned.append((record, cues, matched, edits))
    verdicts = _verdicts(score, threshold, X, needed)

    traces = []
    for i, (record, cues, matched, edits) in enumerate(planned):
        arms = {}
        for arm, cue in cues.items():
            # Without a cue the search falls back to V's registry order.
            outcomes = {f"{cap}x{budget}": run_search(edits[cue][cap],
                                                      lambda edit: verdicts[i, edit], budget)
                        for cap in caps for budget in budgets}
            submitted = edits[cue][1][:outcomes[f"1x{max(budgets)}"][1] - 1]
            arms[arm] = {"cue": None if cue is None else features[cue]["name"], "cells": outcomes,
                         "one_coordinate_history": [
                             [features[j]["name"], value, verdicts[i, ((j, value),)]]
                             for ((j, value),) in submitted]}
        traces.append({"study": study, "model": model_name, "serial": record["serial"],
                       "group": record["group"], "matched": matched, "arms": arms})

    matched_rows = [row for row in traces if row["matched"]]
    arm, comparator = spec["primary_contrast"]
    differences: dict[str, list[int]] = defaultdict(list)
    for row in matched_rows:
        differences[row["group"]].append(int(row["arms"][arm]["cells"][primary_cell][0])
                                         - int(row["arms"][comparator]["cells"][primary_cell][0]))
    bootstrap = config["bootstrap"]
    interval = [100 * value for value in grouped_interval(
        differences, spec["bootstrap_seeds"][model_name], bootstrap["replicates"],
        bootstrap["quantiles"])]
    summary = {
        "detector": fixed_threshold_metrics(scores, evaluation["y"], threshold),
        "detected_starts": len(traces),
        "detected_groups": len({row["group"] for row in traces}),
        "matched_rows": len(matched_rows), "matched_groups": len(differences),
        "coverage": len(matched_rows) / len(traces),
        "primary": {"cell": primary_cell, "contrast": f"{arm}-{comparator}",
                    **paired_contrast(matched_rows, arm, comparator, primary_cell),
                    "interval_97_5_points": interval,
                    "interval_half_width_points": (interval[1] - interval[0]) / 2},
        "matched_arms": _arm_cells(matched_rows, spec["arms"], cells),
        "matched_cue_counts": {name: dict(sorted(Counter(
            row["arms"][name]["cue"] for row in matched_rows
            if row["arms"][name]["cue"] is not None).items())) for name in spec["arms"]},
        "candidate_endpoints": {feature["name"]: list(values)
                                for feature, values in zip(features, endpoints)},
        "reference_values": {feature["name"]: float(value)
                             for feature, value in zip(features, references)},
    }
    if study == "first_available":
        summary["all_start_arms"] = _arm_cells(traces, ["V", "S", "M_global"], [primary_cell])
    else:
        gate = spec["adequacy"]
        summary["secondary_M_minus_F"] = paired_contrast(matched_rows, "M", "F", primary_cell)
        summary["adequacy"] = {
            "matched_groups_passed": len(differences) >= gate["minimum_matched_groups"],
            "half_width_passed": (interval[1] - interval[0]) / 2 <= gate["maximum_half_width_points"]}
    return summary, traces


def run_vector_studies(config_path: Path, matrix_path: Path, registry_path: Path,
                       newer_split_path: Path, step05_path: Path,
                       step05_model_dir: Path) -> tuple[dict, list[dict], dict]:
    """Run both studies. Returns the public aggregate, private traces, refitted models."""
    config = load_config(config_path)
    versions = _versions()
    step05 = json.loads(step05_path.read_text(encoding="utf-8"))
    hashes = {"config": sha256_file(config_path), "matrix": sha256_file(matrix_path),
              "registry": sha256_file(registry_path), "newer_split": sha256_file(newer_split_path),
              "step05_aggregate": sha256_file(step05_path)}
    if (hashes["matrix"] != step05["input_sha256"]["matrix"]
            or hashes["registry"] != step05["input_sha256"]["registry"]
            or hashes["newer_split"] != config["input_sha256"]["newer_split"]):
        raise VectorStudyError("Matrix, registry, or newer split hash mismatch")
    features = config["features"]
    registry = json.loads(registry_path.read_text(encoding="utf-8"))["features"]
    if ([item["name"] for item in registry] != [item["name"] for item in features]
            or [item["type"] == "boolean" for item in registry]
            != [item["kind"] == "binary" for item in features]
            or [item["type"] == "integer" for item in registry]
            != [item["kind"] == "integer" for item in features]):
        raise VectorStudyError("Configured features differ from the frozen registry")
    # Family labels may be spelled differently, but the grouping must be the same.
    pairs = {(mine["family"], frozen["family"]) for mine, frozen in zip(features, registry)}
    if not len(pairs) == len({a for a, _ in pairs}) == len({b for _, b in pairs}):
        raise VectorStudyError("Configured families differ from the frozen registry")

    records = read_matrix(matrix_path, [feature["name"] for feature in features])
    assignments = {"original": {record["serial"]: record["split"] for record in records},
                   "newer": newer_assignment(newer_split_path, records)}
    results, traces, refitted = {}, [], {}
    for study, spec in config["studies"].items():
        parts = partition(records, assignments[spec["split"]], SPLIT_NAMES[spec["split"]],
                          spec["expected_rows"])
        results[study] = {
            "partitions": {role: {"rows": len(part["y"]),
                                  "groups": len({row["group"] for row in part["records"]}),
                                  "phishing": int(np.count_nonzero(part["y"] == 1)),
                                  "benign": int(np.count_nonzero(part["y"] == 0))}
                           for role, part in parts.items()},
            "models": {}}
        for name in MODELS:
            if spec["models"] == "step05":
                path = step05_model_dir / f"{name}.joblib"
                hashes[f"step05_model_{name}"] = sha256_file(path)
                if hashes[f"step05_model_{name}"] != step05["models"][name]["model_sha256"]:
                    raise VectorStudyError("Step 5 model hash mismatch")
                model = joblib.load(path)
                development = step05["models"][name]["development"]
            else:
                refit = spec["refit"]
                model = _numeric_model(name, refit[name], {
                    "seed": refit["seed"],
                    "reference": {"gradient_boosting": {"learning_rate": 0.05,
                                                        "min_samples_leaf": 20, "subsample": 1.0}}})
                _fit(model, parts["train"]["X"], parts["train"]["y"])
                development = _metrics(model.predict_proba(parts["development"]["X"])[:, 1],
                                       parts["development"]["y"], refit["development_fpr_target"])
                refitted[name] = model
            summary, rows = evaluate_study(study, name, model, development["threshold"],
                                           parts, config)
            results[study]["models"][name] = {"development": development, **summary}
            traces.extend(rows)
    aggregate = {
        "schema_version": 1, "dataset": "CompPhish v4",
        "scope": "abstract feature-vector prediction flips; no URL, HTML, or page was edited",
        "status": config["status"], "versions": versions, "input_sha256": hashes,
        "primary_cell": config["primary_cell"], "bootstrap": config["bootstrap"],
        "studies": results, "trace_rows": len(traces),
        "phish360_opened": False,
    }
    return aggregate, traces, refitted
