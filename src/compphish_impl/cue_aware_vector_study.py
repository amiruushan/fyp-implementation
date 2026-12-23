"""Step 20: do truthful explanations help an attacker who already learned from verdicts?

Experiment A compares trained and untrained attackers, with and without the
model-selected cue, and two uses of the published FIGA attack. Experiment B
changes only the explanation. Both edit feature vectors, not URLs or pages.

The attacker learns on the original CompPhish development partition and is
evaluated on the original final partition, which earlier work had opened.
"""

from __future__ import annotations

import argparse
import json
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier

from . import explanations as ex
from . import trained_attacker as ta
from . import vector_studies as vs
from .detector_training import _versions
from .provenance import environment, revision, sha256_file


class CueAwareStudyError(ValueError):
    """A protocol, input or sanity check failed."""


CONFIG_SHA256 = "74c7c5b2e8890f20c2adc5889031344b7152982936992cf64a47f1343ade6e82"
REPO_ROOT = Path(__file__).resolve().parents[2]


def load_config(path: Path) -> dict:
    if sha256_file(path) != CONFIG_SHA256:
        raise CueAwareStudyError("Configuration differs from the committed Step 20 protocol")
    return json.loads(path.read_text(encoding="utf-8"))


@dataclass
class Setting:
    """One detector with its learning and evaluation pages."""

    score: Callable[[np.ndarray], np.ndarray]
    threshold: float
    slots: list[tuple[int, float]]     # candidate changes in registry order
    learn: ta.Pages
    test: ta.Pages
    X_learn: np.ndarray
    X_test: np.ndarray
    serials: list[str]


def candidate_slots(endpoints: list[tuple[float, ...]]) -> list[tuple[int, float]]:
    return [(j, value) for j, values in enumerate(endpoints) for value in values]


def candidate_outcomes(score, threshold: float, X: np.ndarray,
                       slots: list[tuple[int, float]]) -> tuple[np.ndarray, np.ndarray]:
    """Which single changes exist for each vector, and which give a negative verdict."""
    available = np.column_stack([X[:, j] != value for j, value in slots])
    flips = np.zeros_like(available)
    for k, (j, value) in enumerate(slots):
        changed = X.copy()
        changed[:, j] = value
        flips[:, k] = score(changed) < threshold
    return available, flips & available


def page_context(X: np.ndarray, names: list[str], median_length: float) -> np.ndarray:
    """The three visible yes/no facts used by the Step 7 attacker."""
    return ((X[:, names.index("num_query_params")] > 0) * 4 + (X[:, names.index("no_of_images")] > 0) * 2
            + (X[:, names.index("url_length")] > median_length)).astype(int)


def cue_first(cues: list[tuple[int, ...]], slots: list[tuple[int, float]]) -> np.ndarray:
    """Mark the candidates that change each page's first named feature."""
    slot_feature = np.array([j for j, _ in slots])
    return np.array([slot_feature == cue[0] if cue else np.zeros(len(slots), bool) for cue in cues])


# --- FIGA, adapted to verdict queries ---------------------------------------

def figa_direction(X: np.ndarray, y: np.ndarray, seed: int) -> tuple[np.ndarray, np.ndarray]:
    """Feature ranking by Gini importance, and the direction from phishing to benign means."""
    forest = RandomForestClassifier(n_estimators=200, random_state=seed).fit(X, y)
    return (np.argsort(-forest.feature_importances_, kind="stable"),
            np.sign(X[y == 0].mean(axis=0) - X[y == 1].mean(axis=0)))


def figa_priority(X: np.ndarray, slots: list[tuple[int, float]], ranking: np.ndarray,
                  direction: np.ndarray) -> np.ndarray:
    """FIGA's order on the shared single changes: right-direction values by importance first."""
    place = np.empty(len(ranking), dtype=int)
    place[ranking] = np.arange(len(ranking))
    return np.column_stack([-(place[j] + len(place) * (np.sign(value - X[:, j]) != direction[j]))
                            for j, value in slots]).astype(float)


def figa_vectors(X: np.ndarray, lower: np.ndarray, upper: np.ndarray, integer: np.ndarray,
                 ranking: np.ndarray, direction: np.ndarray, n: int, epsilon: float) -> np.ndarray:
    """The published one-shot attack: move the top n scaled features by an equal share of epsilon."""
    span = np.where(upper > lower, upper - lower, 1.0)
    scaled = np.clip((X - lower) / span, 0, 1)
    step = epsilon / n * scaled.sum(axis=1)
    changed = X.copy()
    for j in ranking[:n]:
        value = np.clip(scaled[:, j] + direction[j] * step, 0, 1) * span[j] + lower[j]
        if integer[j]:  # round back towards the original value
            value = np.where(value > X[:, j], np.floor(value + 1e-9), np.ceil(value - 1e-9))
        changed[:, j] = value
    return changed


def figa_as_published(setting: Setting, labelled: tuple[np.ndarray, np.ndarray], integer: np.ndarray,
                      ranking: np.ndarray, direction: np.ndarray, spec: dict,
                      learning_index: list[int]) -> tuple[np.ndarray, list]:
    """Pick up to four (n, epsilon) settings on learning pages, then submit them in order."""
    X, _ = labelled
    lower, upper = X.min(axis=0), X.max(axis=0)

    def flips(pages: np.ndarray, n: int, epsilon: float) -> np.ndarray:
        return setting.score(figa_vectors(pages, lower, upper, integer, ranking, direction,
                                          n, epsilon)) < setting.threshold
    grid = [(n, epsilon) for n in spec["features"] for epsilon in spec["epsilons"]]
    learned = {choice: flips(setting.X_learn[learning_index], *choice) for choice in grid}
    chosen, left = [], np.ones(len(learning_index), dtype=bool)
    for _ in range(spec["submissions"]):
        best = max(grid, key=lambda choice: (learned[choice] & left).sum())
        if not (learned[best] & left).any():
            break
        chosen.append(best)
        left &= ~learned[best]
    queries = np.zeros(len(setting.X_test), dtype=int)
    for position, choice in enumerate(chosen):
        queries[(queries == 0) & flips(setting.X_test, *choice)] = position + 2
    return queries, chosen


# --- Arms -------------------------------------------------------------------

def _trained_draw(learn: ta.Pages, test: ta.Pages, explained: tuple[ta.Explanation, ta.Explanation],
                  index: list[int], budget: int, max_queries: int,
                  first: np.ndarray | None) -> dict:
    learn_explained, test_explained = explained
    policy, success = ta.fit_attacker(learn.take(index), learn_explained.take(index), budget)
    tried = ta.run_attack(policy, test, test_explained, max_queries, first)
    return {"tried": tried, "queries": ta.queries_to_flip(test, tried), "learner": policy.name,
            "cross_validated_success": success}


def run_trained(setting: Setting, explained, draws: list[list[int]], config: dict,
                jobs: int, first: np.ndarray | None = None) -> list[dict]:
    """Repeat one arm over the draws. ``explained`` may hold one explanation pair per draw."""
    pairs = explained if isinstance(explained, list) else [explained] * len(draws)
    return joblib.Parallel(n_jobs=jobs)(
        joblib.delayed(_trained_draw)(setting.learn, setting.test, pair, index,
                                      config["primary_queries"], max(config["query_budgets"]), first)
        for pair, index in zip(pairs, draws, strict=True))


def success_rates(runs: list[dict], budget: int) -> np.ndarray:
    """Per-page success by the budget, averaged over the draws."""
    return np.mean([ta.flipped_by(run["queries"], budget) for run in runs], axis=0)


def pages_of_training(curve: dict[int, float], goal: float) -> dict:
    """Smallest number of learning pages whose success reaches a goal, by linear interpolation."""
    sizes = sorted(curve)
    for low, high in zip([None, *sizes], sizes):
        if curve[high] >= goal:
            if low is None:
                return {"pages": float(high), "reached": True}
            share = (goal - curve[low]) / (curve[high] - curve[low])
            return {"pages": low + share * (high - low), "reached": True}
    return {"pages": None, "reached": False}


def build_setting(model, threshold: float, parts: dict, config: dict, grammar: dict) -> tuple[Setting, dict]:
    features = grammar["features"]
    names = [feature["name"] for feature in features]
    train = parts["train"]["X"]
    endpoints = vs.candidate_endpoints(train, features, grammar["candidate_grammar"]["numeric_quantiles"])
    slots = candidate_slots(endpoints)

    def score(X: np.ndarray) -> np.ndarray:
        values = model.predict_proba(X)[:, 1]
        if not np.isfinite(values).all():
            raise CueAwareStudyError("Detector produced non-finite scores")
        return values

    median_length = float(np.median(train[:, names.index("url_length")]))
    pages, kept = {}, {}
    for role in ("development", "evaluation"):
        part = parts[role]
        detected = np.flatnonzero((part["y"] == 1) & (score(part["X"]) >= threshold))
        X = part["X"][detected]
        available, flips = candidate_outcomes(score, threshold, X, slots)
        pages[role] = ta.Pages(X, page_context(X, names, median_length), available, flips,
                               tuple(part["records"][i]["group"] for i in detected))
        kept[role] = (X, [part["records"][i]["serial"] for i in detected])
    setting = Setting(score, threshold, slots, pages["development"], pages["evaluation"],
                      kept["development"][0], kept["evaluation"][0], kept["evaluation"][1])
    return setting, {"names": names, "references": vs.reference_values(train, features),
                     "changeable": np.array([bool(values) for values in endpoints])}


def explain(setting: Setting, model_name: str, model, train: np.ndarray, info: dict,
            config: dict, grammar: dict) -> dict[str, tuple[ta.Explanation, ta.Explanation]]:
    """Every realistic explanation for the learning pages and the evaluated pages."""
    count, spec = len(info["names"]), config["explanations"]
    binary = np.array([feature["kind"] == "binary" for feature in grammar["features"]])
    slot_feature = np.array([j for j, _ in setting.slots])
    background = train[np.random.default_rng(spec["shap_background_seed"]).choice(
        len(train), size=min(spec["shap_background_rows"], len(train)), replace=False)]
    lists: dict[str, list] = {"one_cue": [], "top_three": [], "shap_three": [], "lime_three": []}
    for X, pages in ((setting.X_learn, setting.learn), (setting.X_test, setting.test)):
        reductions = vs.score_reductions(setting.score, X, info["references"])
        has_change = np.column_stack([pages.available[:, slot_feature == j].any(axis=1) for j in range(count)])
        eligible = has_change & (X != info["references"])
        minimum = grammar["minimum_positive_score_reduction"]
        lists["one_cue"].append(ex.ranked_cues(reductions, eligible, 1, minimum))
        lists["top_three"].append(ex.ranked_cues(reductions, eligible, 3, minimum))
        if model_name == "logistic_regression":
            scaler, classifier = model[0], model[-1]
            shap = ex.linear_shap(classifier.coef_[0] / scaler.scale_, X, background)
        else:
            shap = ex.boosting_shap(model, X, background)
        lists["shap_three"].append(ex.signed_top(shap, 3))
        lists["lime_three"].append(ex.signed_top(ex.lime_weights(
            setting.score, X, train, binary, spec["lime_samples"], spec["lime_seed"]), 3))
    # Encode both sets together so that their codes share one scale.
    explained = {}
    for name, (learn, test) in lists.items():
        joint = ex.as_explanation(learn + test, count)
        explained[name] = (joint.take(range(len(learn))), joint.take(range(len(learn), len(learn) + len(test))))
    explained["lists"] = lists
    return explained


def random_cues(pages: ta.Pages, slots: list[tuple[int, float]], features: int,
                seed: list[int]) -> list[tuple[int, ...]]:
    """One random feature that has a candidate change, drawn afresh for every page."""
    rng, slot_feature = np.random.default_rng(seed), np.array([j for j, _ in slots])
    return [(int(rng.choice(np.unique(slot_feature[row]))),) if row.any() else () for row in pages.available]


def study_detector(name: str, model, threshold: float, parts: dict, config: dict, grammar: dict,
                   jobs: int) -> tuple[dict, list[dict], list[dict]]:
    setting, info = build_setting(model, threshold, parts, config, grammar)
    count, budget, budgets = len(info["names"]), config["primary_queries"], config["query_budgets"]
    limit = max(budgets)
    learn, test = setting.learn, setting.test
    nothing = (ta.no_explanation(len(learn.facts)), ta.no_explanation(len(test.facts)))
    draws = ta.learning_draws(learn.groups, config["learning_pages"], config["learning_draws"],
                              config["learning_seed"])

    # The attacker's own pages come first: no evaluated outcome is read if this check fails.
    own_fixed = ta.queries_to_flip(learn, ta.run_attack(ta.FixedOrder(), learn, nothing[0], budget))
    fixed_on_draws = float(np.mean([ta.flipped_by(own_fixed[index], budget).mean() for index in draws]))
    trained_none = run_trained(setting, nothing, draws, config, jobs)
    trained_on_draws = float(np.mean([max(run["cross_validated_success"].values()) for run in trained_none]))
    if trained_on_draws <= fixed_on_draws:
        raise CueAwareStudyError("The trained attacker does not beat the fixed order on its own pages")

    explained = explain(setting, name, model, parts["train"]["X"], info, config, grammar)
    lists = explained.pop("lists")
    learn_cue, test_cue = lists["one_cue"]
    named_first = cue_first(test_cue, setting.slots)

    def single(policy, first=None) -> list[dict]:
        tried = ta.run_attack(policy, test, nothing[1], limit, first)
        return [{"tried": tried, "queries": ta.queries_to_flip(test, tried)}]

    slot_order = -np.arange(len(setting.slots), dtype=float)
    arms = {"untrained_none": single(ta.FixedOrder()),
            "untrained_cue": single(ta.PageOrder(slot_order + 1000.0 * named_first)),
            "trained_none": trained_none}
    for label in ("one_cue", "top_three", "shap_three", "lime_three"):
        arms[f"trained_{label}"] = run_trained(setting, explained[label], draws, config, jobs)
    arms["forced_cue"] = run_trained(setting, nothing, draws, config, jobs, named_first)

    # Random cues: several cue draws for every draw of learning pages.
    pairs, repeated = [], []
    for draw, index in enumerate(draws):
        for repeat in range(config["random_cue_draws"] // len(draws)):
            seed = [config["random_cue_seed"], draw, repeat]
            pairs.append(tuple(ex.as_explanation(random_cues(pages, setting.slots, count, [*seed, side]), count)
                               for side, pages in enumerate((learn, test))))
            repeated.append(index)
    arms["trained_random_cue"] = run_trained(setting, pairs, repeated, config, jobs)

    # The perfect hint names the first change that works, so it is tried first.
    hint = np.zeros_like(test.flips)
    reachable = test.flips.any(axis=1)
    hint[reachable, test.flips[reachable].argmax(axis=1)] = True
    arms["perfect_hint"] = run_trained(setting, nothing, draws, config, jobs, hint)
    if not all(np.array_equal(run["queries"] == 2, reachable) for run in arms["perfect_hint"]):
        raise CueAwareStudyError("The perfect hint missed a reachable page")

    labelled = (parts["development"]["X"], parts["development"]["y"])
    ranking, direction = figa_direction(*labelled, config["figa"]["forest_seed"])
    arms["figa_order"] = single(ta.PageOrder(figa_priority(setting.X_test, setting.slots, ranking, direction)))
    integer = np.array([feature["kind"] != "real" for feature in grammar["features"]])
    published, chosen = figa_as_published(setting, labelled, integer, ranking, direction,
                                          config["figa"]["published_form"], draws[0])

    rates = {arm: success_rates(runs, budget) for arm, runs in arms.items()}
    curves: dict[str, dict[int, float]] = {}
    for arm, explanation, start in (("none", nothing, "untrained_none"),
                                    ("one_cue", explained["one_cue"], "untrained_cue")):
        curves[arm] = {0: float(rates[start].mean())}
        for size in config["training_curve"]:
            runs = (arms[f"trained_{arm}"] if size == config["learning_pages"] else
                    run_trained(setting, explanation, [index[:size] for index in draws], config, jobs))
            curves[arm][size] = float(success_rates(runs, budget).mean())

    spec, bootstrap = config["experiments"], config["bootstrap"]

    def compare(values: np.ndarray, level: float) -> dict:
        return ta.contrast(values, test.groups, config["bootstrap"]["seed"], bootstrap["replicates"],
                           level, config["margin_points"])
    cue_gain = rates["trained_one_cue"] - rates["trained_none"]
    untrained_gain = rates["untrained_cue"] - rates["untrained_none"]
    level_a, level_b = spec["A"]["interval_level"], spec["B"]["interval_level"]
    summary = {
        "detected": {"learning_pages": len(learn.facts), "learning_groups": len(set(learn.groups)),
                     "evaluated_pages": len(test.facts), "evaluated_groups": len(set(test.groups))},
        "group_minimum_passed": len(set(test.groups)) >= config["minimum_groups"],
        "candidates": [[info["names"][j], value] for j, value in setting.slots],
        "own_page_check": {"fixed_order_success": fixed_on_draws, "trained_success": trained_on_draws},
        "arms": {arm: {"draws": len(runs), "success_percent": {
                     str(b): 100 * float(success_rates(runs, b).mean()) for b in budgets},
                     "range_over_draws_percent": [float(f(
                         [100 * ta.flipped_by(run["queries"], budget).mean() for run in runs])) for f in (min, max)],
                     **({"learners": {key: sum(run["learner"] == key for run in runs)
                                      for key in sorted({run["learner"] for run in runs})}}
                        if "learner" in runs[0] else {})}
                 for arm, runs in arms.items()},
        "figa_as_published": {"settings": [list(choice) for choice in chosen], "success_percent": {
            str(b): 100 * float(ta.flipped_by(published, b).mean()) for b in budgets if b <= budget},
            "note": "changes several features at once, so it is not matched to the other arms"},
        "cue_coverage": float(np.mean([bool(cue) for cue in test_cue])),
        "A": {"trained_cue_gain": compare(cue_gain, level_a),
              "untrained_cue_gain": compare(untrained_gain, level_a),
              "drop_in_gain": compare(untrained_gain - cue_gain, level_a),
              "descriptive": {
                  "forced_cue_minus_trained_none": {str(b): 100 * float(
                      (success_rates(arms["forced_cue"], b) - success_rates(trained_none, b)).mean()) for b in budgets},
                  "figa_order_minus_trained_none": 100 * float((rates["figa_order"] - rates["trained_none"]).mean()),
                  "room_points": 100 * float((rates["perfect_hint"] - rates["trained_none"]).mean())},
              "training_curve_percent": {arm: {str(size): 100 * value for size, value in curve.items()}
                                         for arm, curve in curves.items()},
              "pages_without_cue_to_match_untrained_cue": pages_of_training(curves["none"], curves["one_cue"][0])},
        "B": {"role": "main" if name == spec["B"]["main_detector"] else "secondary",
              "contrasts": {f"{arm}_minus_{other}": compare(rates[f"trained_{arm}"] - rates[f"trained_{other}"], level_b)
                            for arm, other in spec["B"]["contrasts"]},
              "gain_over_none_points": {arm: 100 * float((rates[f"trained_{arm}"] - rates["trained_none"]).mean())
                                        for arm in ("random_cue", "one_cue", "top_three", "shap_three", "lime_three")}},
    }
    pages = [{"model": name, "serial": serial, "group": group,
              "available": np.flatnonzero(test.available[i]).tolist(),
              "flips": np.flatnonzero(test.flips[i]).tolist(),
              "one_cue": list(test_cue[i]), "figa_as_published_queries": int(published[i])}
             for i, (serial, group) in enumerate(zip(setting.serials, test.groups))]
    orders = [{"model": name, "arm": arm, "draw": draw, "tried": run["tried"]}
              for arm, runs in arms.items() for draw, run in enumerate(runs)]
    return summary, pages, orders


def run_study(config_path: Path, grammar_path: Path, matrix_path: Path, registry_path: Path,
              step05_path: Path, model_dir: Path, jobs: int) -> tuple[dict, list[dict], list[dict]]:
    config = load_config(config_path)
    grammar = vs.load_config(grammar_path)
    versions = _versions()
    step05 = json.loads(step05_path.read_text(encoding="utf-8"))
    hashes = {"config": sha256_file(config_path), "candidate_grammar": sha256_file(grammar_path),
              "matrix": sha256_file(matrix_path), "registry": sha256_file(registry_path),
              "step05_aggregate": sha256_file(step05_path)}
    if (hashes["matrix"] != step05["input_sha256"]["matrix"]
            or hashes["registry"] != step05["input_sha256"]["registry"]):
        raise CueAwareStudyError("Matrix or registry hash mismatch")
    records = vs.read_matrix(matrix_path, [feature["name"] for feature in grammar["features"]])
    parts = vs.partition(records, {record["serial"]: record["split"] for record in records},
                         vs.SPLIT_NAMES["original"], grammar["studies"]["first_available"]["expected_rows"])
    detectors, pages, orders = {}, [], []
    for name in vs.MODELS:
        path = model_dir / f"{name}.joblib"
        hashes[f"model_{name}"] = sha256_file(path)
        if hashes[f"model_{name}"] != step05["models"][name]["model_sha256"]:
            raise CueAwareStudyError("Step 5 model hash mismatch")
        detectors[name], page_rows, order_rows = study_detector(
            name, joblib.load(path), step05["models"][name]["development"]["threshold"], parts,
            config, grammar, jobs)
        pages += page_rows
        orders += order_rows
    return ({"schema_version": 1, "dataset": "CompPhish v4", "status": config["status"],
             "scope": "abstract feature-vector prediction flips; no URL, HTML, or page was edited",
             "versions": versions, "input_sha256": hashes, "primary_queries": config["primary_queries"],
             "margin_points": config["margin_points"], "bootstrap": config["bootstrap"],
             "detectors": detectors, "phish360_opened": False}, pages, orders)


def main(argv: list[str] | None = None) -> int:
    from .cue_aware_verification import verify_vector_run

    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("config", "candidate-grammar", "matrix", "registry", "step05-aggregate",
                 "step05-model-dir", "output-dir"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=-1)
    args = parser.parse_args(argv)
    if args.output_dir.exists() or not args.output_dir.resolve().is_relative_to((REPO_ROOT / ".runs").resolve()):
        raise CueAwareStudyError("The output directory must be new and under the ignored .runs folder")
    code = revision(REPO_ROOT)
    if code["dirty"] is not False:
        raise CueAwareStudyError("Commit the protocol and code before running")
    started = perf_counter()
    summary, pages, orders = run_study(args.config, args.candidate_grammar, args.matrix, args.registry,
                                       args.step05_aggregate, args.step05_model_dir, args.jobs)
    args.output_dir.mkdir(parents=True)
    saved = {}
    for label, rows in (("pages", pages), ("orders", orders)):
        path = args.output_dir / f"private_{label}.jsonl"
        with path.open("x", encoding="utf-8") as stream:
            for row in rows:
                stream.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
        summary[f"private_{label}_sha256"] = sha256_file(path)
        saved[label] = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    summary["verification"] = verify_vector_run(load_config(args.config), summary, saved["pages"], saved["orders"])
    aggregate = args.output_dir / "aggregate.json"
    aggregate.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (args.output_dir / "run_manifest.json").write_text(json.dumps({
        "stage": "step20_cue_aware_vector_study", "created_utc": datetime.now(timezone.utc).isoformat(),
        "code": code, "environment": environment(), "elapsed_seconds": round(perf_counter() - started, 3),
        "aggregate_sha256": sha256_file(aggregate)}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"aggregate": str(aggregate), "verification": summary["verification"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
