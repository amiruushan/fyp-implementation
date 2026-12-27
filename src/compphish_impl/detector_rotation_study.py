"""Step 26: does a truthful explanation undo the protection of rotating detectors?

A pool of detectors serves pages at random, and the attacker does not know
which one is active. A truthful cue is computed from the active detector, so
it can reveal the detector. A pool cue is computed from the page and the whole
pool, so it cannot. All edits change feature vectors, not pages.
"""

from __future__ import annotations

import argparse
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter

import joblib
import numpy as np

from . import cue_aware_vector_study as step20
from . import explanations as ex
from . import trained_attacker as ta
from . import vector_studies as vs
from .detector_training import _fit, _metrics, _numeric_model
from .first_cue_loss import pad
from .provenance import environment, revision, sha256_file


class RotationError(ValueError):
    """A protocol, input or sanity check failed."""


CONFIG_SHA256 = "818fd437d585687d620b02c9ae66e31cba1de9aa0ad78db284f6a4e244b5c21b"
REPO_ROOT = Path(__file__).resolve().parents[2]
POOL_ARMS = ("none", "cue", "random_cue", "pool_cue", "identity")
SINGLE_ARMS = ("none", "cue")


def load_config(path: Path) -> dict:
    if sha256_file(path) != CONFIG_SHA256:
        raise RotationError("Configuration differs from the committed Step 26 protocol")
    return json.loads(path.read_text(encoding="utf-8"))


# --- Pools ------------------------------------------------------------------

@dataclass
class Detector:
    model: object
    features: np.ndarray
    threshold: float

    def score(self, X: np.ndarray) -> np.ndarray:
        values = self.model.predict_proba(X[:, self.features])[:, 1]
        if not np.isfinite(values).all():
            raise RotationError("Detector produced non-finite scores")
        return values


def fit_pool(name: str, parts: dict, config: dict, params: dict, training: dict, index: int,
             same_features: bool) -> tuple[list[Detector], dict]:
    """Fit one pool. Detectors differ in their features, or only in their training rows."""
    train, development = parts["train"], parts["development"]
    count, spec = train["X"].shape[1], config["pool"]
    pool, reports = [], []
    groups = np.array([record["group"] for record in train["records"]])
    for h in range(spec["detectors"]):
        seed = config["same_feature_pool"]["seed"] if same_features else spec["seed"]
        rng = np.random.default_rng([seed, index, h])
        for redraws in range(spec["maximum_redraws"] + 1):  # until the detector is usable on development pages
            rows, features = np.arange(len(train["y"])), np.arange(count)
            if same_features:
                group_names = np.unique(groups)
                share = config["same_feature_pool"]["row_share"]
                kept = rng.choice(group_names, int(len(group_names) * share), replace=False)
                rows = np.flatnonzero(np.isin(groups, kept))
            else:
                features = np.sort(rng.choice(count, spec["features_each"], replace=False))
            model = _numeric_model(name, params, training)
            _fit(model, train["X"][np.ix_(rows, features)], train["y"][rows])
            detector = Detector(model, features, 0.0)
            metrics = _metrics(detector.score(development["X"]), development["y"], config["false_positive_target"])
            detector.threshold = metrics["threshold"]
            if metrics["recall"] >= spec["minimum_development_recall"]:
                break
        else:
            raise RotationError("No detector reached the recall floor")
        predicted, y = detector.score(parts["evaluation"]["X"]) >= detector.threshold, parts["evaluation"]["y"]
        reports.append({"features": features.tolist(), "redraws": redraws, "development_recall": metrics["recall"],
                        "development_fpr": metrics["fpr"], "evaluation_recall": float(predicted[y == 1].mean()),
                        "evaluation_fpr": float(predicted[y == 0].mean())})
        pool.append(detector)
    return pool, {"detectors": reports, **{key: float(np.mean([report[key] for report in reports])) for key in
                  ("development_recall", "development_fpr", "evaluation_recall", "evaluation_fpr")}}


@dataclass
class Served:
    """Every pair of a phishing page and a pool detector that detects it."""

    pages: ta.Pages
    page: np.ndarray       # page number of each pair
    active: np.ndarray     # detector of each pair
    cue: list[tuple[int, ...]]
    pool_cue: list[tuple[int, ...]]
    pool_cue_true: np.ndarray


def serve(pool: list[Detector], part: dict, slots: list[tuple[int, float]], references: np.ndarray,
          names: list[str], median_length: float, minimum: float) -> Served:
    phishing = np.flatnonzero(part["y"] == 1)
    X, owner = part["X"][phishing], np.array([j for j, _ in slots])
    outcomes = [step20.candidate_outcomes(d.score, d.threshold, X, slots) for d in pool]
    available = outcomes[0][0]
    drops = np.stack([vs.score_reductions(d.score, X, references) for d in pool])
    eligible = (X != references) & np.column_stack(
        [available[:, owner == j].any(axis=1) for j in range(X.shape[1])])
    active, page = np.nonzero(np.stack([d.score(X) >= d.threshold for d in pool]))
    pool_cues = ex.ranked_cues(drops.mean(axis=0), eligible, 1, minimum)
    pool_cue = [pool_cues[i] for i in page]
    groups = tuple(part["records"][phishing[i]]["group"] for i in page)
    pages = ta.Pages(X[page], step20.page_context(X[page], names, median_length), available[page],
                     np.stack([flips for _, flips in outcomes])[active, page], groups)
    return Served(pages, page, active, ex.ranked_cues(drops[active, page], eligible[page], 1, minimum), pool_cue,
                  np.array([bool(cue) and drops[h, i, cue[0]] > minimum
                            for cue, h, i in zip(pool_cue, active, page)]))


# --- What a fully informed attacker could gain -------------------------------

def informed_attacker(served: Served, cue: list[tuple[int, ...]]) -> dict[str, float]:
    """One try, knowing every verdict of every detector but not which one is active.

    The active detector is uniform over those that detect the page. The gain
    from the cue is at most the mean total variation between the attacker's
    beliefs with and without it, which is at most sqrt(information / 2).
    """
    without, with_cue, distance, information = (np.zeros(len(served.page)) for _ in range(4))
    for i in np.unique(served.page):
        pairs = np.flatnonzero(served.page == i)
        flips = served.pages.flips[pairs]
        without[pairs] = flips.mean(axis=0).max()
        for named in {cue[pair] for pair in pairs}:
            block = np.array([pair for pair in pairs if cue[pair] == named])
            with_cue[block] = served.pages.flips[block].mean(axis=0).max()
            distance[block] = 1 - len(block) / len(pairs)
            information[block] = np.log(len(pairs) / len(block))
    result = {"success_without_cue": 100 * float(without.mean()), "success_with_cue": 100 * float(with_cue.mean()),
              "gain_points": 100 * float((with_cue - without).mean()),
              "total_variation_bound_points": 100 * float(distance.mean()),
              "information_nats": float(information.mean()),
              "information_bound_points": 100 * float(np.sqrt(information.mean() / 2))}
    if (result["gain_points"] > result["total_variation_bound_points"] + 1e-9
            or result["total_variation_bound_points"] > result["information_bound_points"] + 1e-9):
        raise RotationError("The information bound failed")
    return result


# --- Attacks ----------------------------------------------------------------

def learning_rows(learn: Served, config: dict, pool: int, draw: int, detector: int | None) -> np.ndarray:
    """Pages from distinct groups, each served by one random detector or always by the same one."""
    seed = [config["learning_seed"], pool, draw]
    if detector is None:
        chosen = np.random.default_rng(seed).integers(0, config["pool"]["detectors"], learn.page.max() + 1)
        rows = np.flatnonzero(learn.active == chosen[learn.page])
    else:
        rows = np.flatnonzero(learn.active == detector)
    picked = ta.learning_draws([learn.pages.groups[i] for i in rows], config["learning_pages"], 1,
                               vs._seeded_int(*seed, detector) % 2**32)[0]
    return rows[picked]


def _attack(learn: ta.Pages, test: ta.Pages, explained, rows: np.ndarray, targets: np.ndarray, budget: int,
            limit: int) -> np.ndarray:
    policy, _ = ta.fit_attacker(learn.take(rows), explained[0].take(rows), budget)
    return pad(ta.run_attack(policy, test.take(targets), explained[1].take(targets), limit), limit - 1)


def run_pool(learn: Served, test: Served, slots: list[tuple[int, float]], config: dict, pool: int,
             features: int, jobs: int) -> dict[str, np.ndarray]:
    """Submitted orders by arm, with axes (draw, pair, try)."""
    size, draws = config["pool"]["detectors"], range(config["learning_draws"])
    split, width = len(learn.page), max(features, config["pool"]["detectors"])

    def encode(first: list, second: list):
        joint = ex.as_explanation(first + second, width)
        return joint.take(range(split)), joint.take(range(split, split + len(second)))
    nothing = (ta.no_explanation(split), ta.no_explanation(len(test.page)))
    fixed = {"none": nothing, "cue": encode(learn.cue, test.cue), "pool_cue": encode(learn.pool_cue, test.pool_cue),
             "identity": encode([(int(h),) for h in learn.active], [(int(h),) for h in test.active])}
    everyone, tasks = np.arange(len(test.page)), []
    for draw in draws:
        rows = learning_rows(learn, config, pool, draw, None)
        chance = encode(*(step20.random_cues(side.pages, slots, features, [config["random_cue_seed"], pool, draw, k])
                          for k, side in enumerate((learn, test))))
        tasks += [(f"pool_{arm}", draw, chance if arm == "random_cue" else fixed[arm], rows, everyone)
                  for arm in POOL_ARMS]
        for h in range(size):
            rows = learning_rows(learn, config, pool, draw, h)
            tasks += [(f"single_{arm}", draw, fixed[arm], rows, np.flatnonzero(test.active == h))
                      for arm in SINGLE_ARMS]
    limit = max(config["query_budgets"])
    done = joblib.Parallel(n_jobs=jobs)(
        joblib.delayed(_attack)(learn.pages, test.pages, explained, rows, targets, config["primary_queries"], limit)
        for _, _, explained, rows, targets in tasks)
    orders = {arm: np.full((len(draws), len(test.page), limit - 1), -1, dtype=np.int8)
              for arm in [f"pool_{a}" for a in POOL_ARMS] + [f"single_{a}" for a in SINGLE_ARMS]}
    for (arm, draw, _, _, targets), result in zip(tasks, done, strict=True):
        orders[arm][draw, targets] = result
    return orders


def success(orders: np.ndarray, flips: np.ndarray, budget: int) -> np.ndarray:
    """Share of draws in which each pair flipped within the limit."""
    allowed = orders[..., :budget - 1].astype(int)
    hit = flips[np.arange(len(flips))[None, :, None], np.maximum(allowed, 0)] & (allowed >= 0)
    return hit.any(axis=2).mean(axis=0)


CONTRASTS = {"rotation_benefit": ({"single_none": 1, "pool_none": -1}),
             "cue_gain_under_rotation": ({"pool_cue": 1, "pool_none": -1}),
             "cue_minus_random_cue_under_rotation": ({"pool_cue": 1, "pool_random_cue": -1}),
             "pool_cue_gain_under_rotation": ({"pool_pool_cue": 1, "pool_none": -1})}
DESCRIPTIVE = {"cue_gain_single_detector": {"single_cue": 1, "single_none": -1},
               "random_cue_gain_under_rotation": {"pool_random_cue": 1, "pool_none": -1},
               "identity_gain_under_rotation": {"pool_identity": 1, "pool_none": -1},
               "extra_cue_gain_from_rotation": {"pool_cue": 1, "pool_none": -1, "single_cue": -1, "single_none": 1}}


def verdict(contrasts: dict) -> str:
    """The main claim needs three positive labels. The repair is judged on its own."""
    needed = ("rotation_benefit", "cue_gain_under_rotation", "cue_minus_random_cue_under_rotation")
    if contrasts["rotation_benefit"]["label"] != "positive":
        return "rotation_did_not_protect"
    if all(contrasts[key]["label"] == "positive" for key in needed):
        return "explanations_undo_rotation"
    if contrasts["cue_gain_under_rotation"]["label"] == "no_material_effect":
        return "explanations_do_not_undo_rotation"
    return "unclear"


def summarise(pools: list[tuple[Served, dict[str, np.ndarray]]], config: dict) -> dict:
    """Average over pools. Every page-detector pair has equal weight, and groups are resampled."""
    groups = [group for served, _ in pools for group in served.pages.groups]
    boot, by_budget = config["bootstrap"], {}
    for budget in config["query_budgets"]:
        rates = {arm: np.concatenate([success(orders[arm], served.pages.flips, budget) for served, orders in pools])
                 for arm in pools[0][1]}

        def contrast(weights: dict[str, int]) -> dict:
            return ta.contrast(sum(w * rates[arm] for arm, w in weights.items()), groups, boot["seed"],
                               boot["replicates"], config["interval_level"], config["margin_points"])
        by_budget[str(budget)] = {
            "success_percent": {arm: 100 * float(values.mean()) for arm, values in rates.items()},
            "best_possible_percent": 100 * float(np.concatenate(
                [served.pages.flips.any(axis=1) for served, _ in pools]).mean()),
            "contrasts": {key: contrast(weights) for key, weights in {**CONTRASTS, **DESCRIPTIVE}.items()},
            "per_pool_points": [{key: 100 * float(sum(
                w * success(orders[arm], served.pages.flips, budget) for arm, w in weights.items()).mean())
                for key, weights in {**CONTRASTS, **DESCRIPTIVE}.items()} for served, orders in pools]}
    main = by_budget[str(config["primary_queries"])]["contrasts"]
    return {"pairs": len(groups), "groups": len(set(groups)), "by_queries": by_budget, "main_answer": verdict(main),
            "pool_cue_repair": main["pool_cue_gain_under_rotation"]["label"],
            "cue_shown": float(np.mean([bool(cue) for served, _ in pools for cue in served.cue])),
            "pool_cue_shown": float(np.mean([bool(cue) for served, _ in pools for cue in served.pool_cue])),
            "pool_cue_true_for_active_detector": float(np.concatenate(
                [served.pool_cue_true for served, _ in pools]).mean()),
            "informed_attacker": {key: [informed_attacker(served, getattr(served, key)) for served, _ in pools]
                                  for key in ("cue", "pool_cue")}}


def verify(summary: dict, pools: list[tuple[Served, dict[str, np.ndarray]]]) -> dict:
    """Recount every success rate from legal saved orders, one attack at a time."""
    from .first_cue_verification import _replay

    replayed = 0
    for arm in pools[0][1]:
        counts, total = {budget: 0 for budget in summary["by_queries"]}, 0
        for served, orders in pools:
            limit = orders[arm].shape[2] + 1
            for draw in orders[arm]:
                for i, order in enumerate(draw):
                    queries = _replay(order, served.pages.available[i], served.pages.flips[i], set(), limit)
                    total += 1
                    for budget in counts:
                        counts[budget] += 0 < queries <= int(budget)
        for budget, count in counts.items():
            if abs(100 * count / total - summary["by_queries"][budget]["success_percent"][arm]) > 1e-9:
                raise RotationError(f"{arm} at {budget} queries does not follow from the saved orders")
        replayed += total
    return {"replayed_orders": replayed, "passed": True}


def run_study(config: dict, grammar_path: Path, training_path: Path, matrix: Path, registry: Path,
              step05_path: Path, jobs: int) -> tuple[dict, dict]:
    versions, grammar = step20._versions(), vs.load_config(grammar_path)
    training = json.loads(training_path.read_text(encoding="utf-8"))
    step05 = json.loads(step05_path.read_text(encoding="utf-8"))
    hashes = {"matrix": sha256_file(matrix), "registry": sha256_file(registry)}
    if any(hashes[key] != step05["input_sha256"][key] for key in hashes):
        raise RotationError("Matrix or registry hash mismatch")
    hashes |= {"step05": sha256_file(step05_path), "training_config": sha256_file(training_path)}
    names = [feature["name"] for feature in grammar["features"]]
    records = vs.read_matrix(matrix, names)
    parts = vs.partition(records, {record["serial"]: record["split"] for record in records},
                         vs.SPLIT_NAMES["original"], grammar["studies"]["first_available"]["expected_rows"])
    train = parts["train"]["X"]
    slots = step20.candidate_slots(vs.candidate_endpoints(
        train, grammar["features"], grammar["candidate_grammar"]["numeric_quantiles"]))
    references, median = vs.reference_values(train, grammar["features"]), float(
        np.median(train[:, names.index("url_length")]))
    detectors, private = {}, {}
    for name in vs.MODELS:
        detectors[name] = {}
        for kind in ("different_features", "same_features"):
            pools, reports = [], []
            for index in range(config["pool"]["pools"]):
                pool, report = fit_pool(name, parts, config, step05["models"][name]["selected_params"], training,
                                        index, kind == "same_features")
                learn, test = (serve(pool, parts[role], slots, references, names, median,
                                     grammar["minimum_positive_score_reduction"])
                               for role in ("development", "evaluation"))
                if len(set(test.pages.groups)) < config["minimum_groups"]:
                    raise RotationError("Too few evaluated groups")
                pools.append((test, run_pool(learn, test, slots, config, index, len(names), jobs)))
                reports.append(report)
            summary = summarise(pools, config)
            detectors[name][kind] = {**summary, "pools": reports, "verification": verify(summary, pools)}
            private[f"{name}_{kind}"] = pools
    return {"versions": versions, "input_sha256": hashes, "detectors": detectors,
            "main_answer": detectors[config["main_detector"]]["different_features"]["main_answer"]}, private


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("config", "candidate-grammar", "training-config", "matrix", "registry", "step05-aggregate",
                 "output-dir"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=-1)
    args = parser.parse_args(argv)
    if args.output_dir.exists() or not args.output_dir.resolve().is_relative_to((REPO_ROOT / ".runs").resolve()):
        raise RotationError("The output directory must be new and under the ignored .runs folder")
    code = revision(REPO_ROOT)
    if code["dirty"] is not False:
        raise RotationError("Commit the protocol and code before running")
    started, config = perf_counter(), load_config(args.config)
    result, private = run_study(config, args.candidate_grammar, args.training_config, args.matrix, args.registry,
                                args.step05_aggregate, args.jobs)
    args.output_dir.mkdir(parents=True)
    for label, pools in private.items():
        for index, (served, orders) in enumerate(pools):
            np.savez_compressed(args.output_dir / f"private_{label}_{index}.npz", flips=served.pages.flips,
                                available=served.pages.available, groups=np.array(served.pages.groups),
                                active=served.active, page=served.page, **orders)
    aggregate = args.output_dir / "aggregate.json"
    aggregate.write_text(json.dumps({
        "schema_version": 1, "stage": "step26_detector_rotation", "dataset": "CompPhish v4",
        "scope": "abstract feature-vector prediction flips; no URL, HTML, or page was edited",
        "config": config, "config_sha256": sha256_file(args.config), "phish360_opened": False, **result},
        indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (args.output_dir / "run_manifest.json").write_text(json.dumps({
        "stage": "step26_detector_rotation", "created_utc": datetime.now(timezone.utc).isoformat(), "code": code,
        "environment": environment(), "elapsed_seconds": round(perf_counter() - started, 3),
        "aggregate_sha256": sha256_file(aggregate)}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"aggregate": str(aggregate), "main_answer": result["main_answer"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
