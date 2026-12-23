"""Step 22: how many detector verdicts does one truthful explanation save an attacker?

``design`` hardens the boosting detector and checks, on the development
partition, that a perfect hint could save enough verdicts. It never runs an
attacker that sees an explanation. ``evaluate`` runs once on the original final
partition, and only when the committed design passed its checks.

Feature vectors are changed, not URLs or pages. Both partitions had been opened
by earlier work, so every result is exploratory. Phish360 is not read.
"""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict, replace
from datetime import datetime, timezone
from itertools import product
from pathlib import Path
from time import perf_counter

import joblib
import numpy as np

from . import cue_aware_vector_study as step20
from . import verdict_campaign as vc
from . import vector_studies as vs
from .detector_training import _fit, _metrics, _numeric_model, _versions
from .phish360_cue_aware_study import committed
from .provenance import environment, revision, sha256_file
from .trained_attacker import label_result


class VerdictCostError(ValueError):
    """A protocol, input or sanity check failed."""


CONFIG_SHA256 = "7687ca00c362de5a74780f8baa23c76f2956280c383399edd429aba88378a1b5"
REPO_ROOT = Path(__file__).resolve().parents[2]
BATCH = 20  # group resamples simulated together


def load_config(path: Path) -> dict:
    if sha256_file(path) != CONFIG_SHA256:
        raise VerdictCostError("Configuration differs from the committed Step 22 protocol")
    return json.loads(path.read_text(encoding="utf-8"))


# --- Hardened detector ------------------------------------------------------

def _score(model, X: np.ndarray) -> np.ndarray:
    return model.predict_proba(X)[:, 1]


def edit_resistance(model, threshold: float, part: dict, slots: list[tuple[int, float]]) -> dict:
    """How far single changes work on detected pages. No explanation is involved."""
    X = part["X"][(part["y"] == 1) & (_score(model, part["X"]) >= threshold)]
    _, flips = step20.candidate_outcomes(lambda values: _score(model, values), threshold, X, slots)
    return {"detected_pages": len(X), "reachable_percent": 100 * float(flips.any(axis=1).mean()),
            "best_single_change_percent": 100 * float(flips.mean(axis=0).max())}


def harden(parts: dict, slots: list[tuple[int, float]], config: dict, training: dict) -> tuple[object, list[dict]]:
    """Retrain on evading copies of training phishing rows, for a fixed number of rounds.

    Every round adds, for each training phishing row that is detected and can be
    flipped, its single change with the lowest score. Thresholds always come
    from benign development rows. No round is chosen or dropped by its result.
    """
    spec, train = config["hardening"], parts["train"]
    X, y, phishing = train["X"], train["y"], train["X"][train["y"] == 1]
    history, added = [], 0
    for number in range(spec["rounds"] + 1):
        model = _numeric_model(spec["base"], spec["params"], training)
        _fit(model, X, y)
        metrics = _metrics(_score(model, parts["development"]["X"]), parts["development"]["y"], spec["fpr_target"])
        threshold = metrics["threshold"]
        history.append({"round": number, "added_rows": added, "development_recall": metrics["recall"],
                        "development_average_precision": metrics["average_precision"], "threshold": threshold,
                        **edit_resistance(model, threshold, parts["development"], slots)})
        if number == spec["rounds"]:
            return model, history
        detected = phishing[_score(model, phishing) >= threshold]
        scores = np.full((len(detected), len(slots)), np.inf)
        for k, (j, value) in enumerate(slots):
            changed = detected.copy()
            changed[:, j] = value
            scores[:, k] = np.where(detected[:, j] != value, _score(model, changed), np.inf)
        evading = np.flatnonzero(scores.min(axis=1) < threshold)
        copies = detected[evading].copy()
        for row, k in zip(copies, scores[evading].argmin(axis=1)):
            row[slots[k][0]] = slots[k][1]
        added = len(copies)
        X, y = np.vstack([X, copies]), np.concatenate([y, np.ones(added, dtype=y.dtype)])
    raise VerdictCostError("Hardening needs at least one round")


# --- Attackers --------------------------------------------------------------

def base_view(pages, X: np.ndarray, slots: list[tuple[int, float]], figa: tuple) -> vc.CampaignPages:
    """The attacker without an explanation starts from FIGA's published feature order."""
    count = len(X)
    return vc.CampaignPages(pages.context, pages.available, pages.flips,
                            vc.prior_order(step20.figa_priority(X, slots, *figa)),
                            np.zeros(count, dtype=int), np.full(count, -1))


def hinted_view(view: vc.CampaignPages) -> vc.CampaignPages:
    """The perfect hint names the first listed change that works, if there is one."""
    return replace(view, hint=np.where(view.flips.any(axis=1), view.flips.argmax(axis=1), -1))


def cued_parts(named: list[tuple], view: vc.CampaignPages, slots: list[tuple[int, float]],
               features: int) -> tuple[np.ndarray, np.ndarray]:
    """Order with the named features first, and a key for the first named item."""
    slot_feature = np.array([j for j, _ in slots])
    rank, key = np.full(view.order.shape, features), np.zeros(len(named), dtype=int)
    for i, items in enumerate(named):
        for place, item in reversed(list(enumerate(items))):
            j, sign = item if isinstance(item, tuple) else (item, 1)
            rank[i, slot_feature == j] = place
            key[i] = 1 + 2 * j + (sign > 0)
    return vc.prior_order(-view.order.astype(float), rank), key


def menu(config: dict, explained: bool) -> list[vc.Setting]:
    spec = config["attacker_menu"]
    uses = list(product((False, True), repeat=2)) if explained else [(False, False)]
    return [vc.Setting(limit, strength, *use) for use in uses
            for limit in spec["page_query_limits"] for strength in spec["prior_strengths"]]


def arm_costs(views: list[vc.CampaignPages], orders: np.ndarray, setting: vc.Setting, target: int) -> dict:
    """Costs over the page orders. Several views, one per cue draw, share the orders evenly."""
    totals, flipped = np.zeros(len(orders), dtype=int), np.zeros(len(orders), dtype=int)
    for v, view in enumerate(views):
        totals[v::len(views)], flipped[v::len(views)], _ = vc.run_campaigns(
            view, orders[v::len(views)], setting, target)
    return {"costs": vc.campaign_cost(totals, flipped, target), "flagged": totals - flipped,
            "complete": bool((flipped >= target).all())}


def tune(views_for, settings: list[vc.Setting], orders: np.ndarray, target: int) -> tuple[vc.Setting | None, float]:
    """The setting with the fewest verdicts among those that always reach the target."""
    best, lowest = None, np.inf
    for setting in settings:
        result = arm_costs(views_for(setting), orders, setting, target)
        if result["complete"] and result["costs"].mean() < lowest:
            best, lowest = setting, float(result["costs"].mean())
    return best, lowest


def _resampled(none_view, cue_view, none_setting, cue_setting, groups, config: dict,
               start: int, stop: int) -> tuple[list[list[float]], int]:
    count, target = config["page_orders"], config["target_flips"]
    orders = np.vstack([vc.page_orders(groups, count, np.random.default_rng([config["bootstrap"]["seed"], b]), True)
                        for b in range(start, stop)])
    means, incomplete = [], 0
    for view, setting in ((none_view, none_setting), (cue_view, cue_setting)):
        totals, flipped, _ = vc.run_campaigns(view, orders, setting, target)
        incomplete += int((flipped < target).sum())
        means.append(vc.campaign_cost(totals, flipped, target).reshape(-1, count).mean(axis=1))
    return np.stack(means, axis=1).tolist(), incomplete


def saving(cost: float, reference: float) -> float:
    return 100 * (1 - cost / reference)


# --- Stages -----------------------------------------------------------------

def load_parts(matrix_path: Path, grammar: dict) -> dict:
    records = vs.read_matrix(matrix_path, [feature["name"] for feature in grammar["features"]])
    return vs.partition(records, {record["serial"]: record["split"] for record in records},
                        vs.SPLIT_NAMES["original"], grammar["studies"]["first_available"]["expected_rows"])


def _slots(parts: dict, grammar: dict) -> list[tuple[int, float]]:
    return step20.candidate_slots(vs.candidate_endpoints(
        parts["train"]["X"], grammar["features"], grammar["candidate_grammar"]["numeric_quantiles"]))


def run_design(config: dict, grammar: dict, training: dict, parts: dict, existing: dict) -> tuple[dict, object]:
    """Harden the detector and measure the room, using training and development rows only."""
    parts = {**parts, "evaluation": parts["development"]}  # the final partition stays unread
    slots = _slots(parts, grammar)
    hardened, history = harden(parts, slots, config, training)
    models = {"hardened_boosting": (hardened, history[-1]["threshold"]), **existing}
    figa = step20.figa_direction(parts["development"]["X"], parts["development"]["y"], config["figa"]["forest_seed"])
    target, detectors = config["target_flips"], {}
    for name, (model, threshold) in models.items():
        setting, _ = step20.build_setting(model, threshold, parts, config, grammar)
        view = base_view(setting.learn, setting.X_learn, slots, figa)
        orders = vc.page_orders(setting.learn.groups, config["page_orders"],
                                np.random.default_rng(config["tuning_seed"]))
        chosen, cost = tune(lambda _: [view], menu(config, False), orders, target)
        hint, hint_cost = tune(lambda _: [hinted_view(view)], menu(config, False), orders, target)
        detectors[name] = {
            "threshold": threshold, "detected_groups": len(set(setting.learn.groups)),
            **edit_resistance(model, threshold, parts["development"], slots),
            "no_cue_setting": asdict(chosen) if chosen else None, "no_cue_verdicts": cost if chosen else None,
            "perfect_hint_setting": asdict(hint) if hint else None,
            "perfect_hint_verdicts": hint_cost if hint else None,
            "room_percent": saving(hint_cost, cost) if chosen and hint else None}
    main, gates = detectors[config["main_detector"]], config["gates"]
    checks = {"target_reached": main["room_percent"] is not None,
              "room": main["room_percent"] is not None and main["room_percent"] >= gates["minimum_room_percent"],
              "groups": main["detected_groups"] >= gates["minimum_groups"],
              "recall": history[-1]["development_recall"] >= gates["minimum_recall"]}
    return {"schema_version": 1, "stage": "design", "dataset": config["dataset"], "status": config["status"],
            "hardening_rounds": history, "detectors": detectors, "checks": checks,
            "design_passed": all(checks.values()), "attackers_with_explanations_run": 0,
            "final_partition_rows_scored": 0, "phish360_opened": False}, hardened


def study_detector(name: str, model, info: dict, config: dict, grammar: dict, parts: dict, figa: tuple,
                   jobs: int) -> tuple[dict, dict]:
    setting, facts = step20.build_setting(model, info["threshold"], parts, config, grammar)
    slots, features, target = setting.slots, len(facts["names"]), config["target_flips"]
    kind = "logistic_regression" if name == "logistic_regression" else "gradient_boosting"
    explained = step20.explain(setting, kind, model, parts["train"]["X"], facts, config, grammar)["lists"]
    views = {"learn": base_view(setting.learn, setting.X_learn, slots, figa),
             "test": base_view(setting.test, setting.X_test, slots, figa)}
    orders = {role: vc.page_orders(pages.groups, config["page_orders"], np.random.default_rng(config[seed]))
              for role, pages, seed in (("learn", setting.learn, "tuning_seed"),
                                        ("test", setting.test, "evaluation_seed"))}
    named = {arm: {"learn": [explained[arm][0]], "test": [explained[arm][1]]}
             for arm in ("one_cue", "top_three", "shap_three", "lime_three")}
    named["random_cue"] = {role: [step20.random_cues(pages, slots, features, [config["random_cue_seed"], draw, side])
                                  for draw in range(config["random_cue_draws"])]
                           for side, (role, pages) in enumerate((("learn", setting.learn), ("test", setting.test)))}
    cued = {arm: {role: [cued_parts(cues, views[role], slots, features) for cues in draws]
                  for role, draws in by_role.items()} for arm, by_role in named.items()}

    def show(arm: str, role: str, chosen: vc.Setting) -> list[vc.CampaignPages]:
        return [vc.with_explanation(views[role], order, key, chosen) for order, key in cued[arm][role]]

    settings = {"none": vc.Setting(**info["no_cue_setting"]) if info["no_cue_setting"] else None,
                "perfect_hint": vc.Setting(**info["perfect_hint_setting"]) if info["perfect_hint_setting"] else None}
    for arm in cued:
        settings[arm] = tune(lambda chosen, arm=arm: show(arm, "learn", chosen), menu(config, True),
                             orders["learn"], target)[0]
    if None in settings.values():
        return {"skipped": "an attacker could not reach the target on development pages"}, {}
    test_views = {"none": [views["test"]], "perfect_hint": [hinted_view(views["test"])],
                  **{arm: show(arm, "test", settings[arm]) for arm in cued}}
    results = {arm: arm_costs(test_views[arm], orders["test"], settings[arm], target) for arm in settings}
    base = float(results["none"]["costs"].mean())
    groups, replicates = setting.test.groups, config["bootstrap"]["replicates"]
    done = joblib.Parallel(n_jobs=jobs)(joblib.delayed(_resampled)(
        test_views["none"][0], test_views["one_cue"][0], settings["none"], settings["one_cue"], groups, config,
        start, min(start + BATCH, replicates)) for start in range(0, replicates, BATCH))
    means = [pair for batch, _ in done for pair in batch]
    savings = [saving(cue, none) for none, cue in means]
    tail = (1 - config["interval_level"]) / 2
    interval = [float(value) for value in np.quantile(savings, [tail, 1 - tail])]
    estimate = saving(float(results["one_cue"]["costs"].mean()), base)
    targets = {}
    for other in config["descriptive_targets"]:
        pair = [arm_costs(test_views[arm], orders["test"], settings[arm], other) for arm in ("none", "one_cue")]
        targets[str(other)] = ({"verdicts": [float(result["costs"].mean()) for result in pair],
                                "saving_percent": saving(pair[1]["costs"].mean(), pair[0]["costs"].mean())}
                               if all(result["complete"] for result in pair) else None)
    final = parts["evaluation"]
    verdicts = _score(model, final["X"]) >= info["threshold"]
    summary = {
        "role": "main" if name == config["main_detector"] else "secondary",
        "detected_pages": len(groups), "detected_groups": len(set(groups)),
        "recall": float(verdicts[final["y"] == 1].mean()), "fpr": float(verdicts[final["y"] == 0].mean()),
        "cue_coverage": float(np.mean([bool(cue) for cue in explained["one_cue"][1]])),
        "arms": {arm: {"setting": asdict(settings[arm]), "mean_verdicts": float(result["costs"].mean()),
                       "mean_flagged_verdicts": float(result["flagged"].mean()),
                       "saving_percent": saving(result["costs"].mean(), base), "always_reached_target": result["complete"]}
                 for arm, result in results.items()},
        "one_cue_saving": {"saving_percent": estimate, "interval_percent": interval,
                           "interval_level": config["interval_level"],
                           "label": label_result(estimate, interval, config["margin_percent"]),
                           "unfinished_resampled_campaigns": sum(count for _, count in done)},
        "other_targets": targets}
    traces = {"model": name, "context": setting.test.context.tolist(),
              "groups": list(groups), "serials": setting.serials,
              "available": [np.flatnonzero(row).tolist() for row in setting.test.available],
              "flips": [np.flatnonzero(row).tolist() for row in setting.test.flips],
              "candidates": len(slots), "page_orders": orders["test"].tolist(), "resampled_means": means,
              "arms": {arm: {"order": test_views[arm][0].order.tolist(), "key": test_views[arm][0].key.tolist(),
                             "submissions": vc.run_campaigns(test_views[arm][0], orders["test"], settings[arm],
                                                             target, record=True)[2]}
                       for arm in ("none", "one_cue")}}
    return summary, traces


def run_evaluation(config: dict, grammar: dict, design: dict, parts: dict, models: dict,
                   jobs: int) -> tuple[dict, list[dict]]:
    if design["design_passed"] is not True:
        raise VerdictCostError("The design did not pass its checks, so the evaluation is not run")
    figa = step20.figa_direction(parts["development"]["X"], parts["development"]["y"], config["figa"]["forest_seed"])
    detectors, traces = {}, []
    for name, info in design["detectors"].items():
        detectors[name], trace = study_detector(name, models[name], info, config, grammar, parts, figa, jobs)
        traces += [trace] if trace else []
    main, gates = detectors[config["main_detector"]], config["gates"]
    checks = {"groups": main.get("detected_groups", 0) >= gates["minimum_groups"],
              "recall": main.get("recall", 0) >= gates["minimum_recall"]}
    return {"schema_version": 1, "stage": "evaluate", "dataset": config["dataset"], "status": config["status"],
            "scope": "abstract feature-vector prediction flips; no URL, HTML, or page was edited",
            "target_flips": config["target_flips"], "margin_percent": config["margin_percent"],
            "detectors": detectors, "checks": checks, "main_result": main.get("one_cue_saving"),
            "phish360_opened": False}, traces


def main(argv: list[str] | None = None) -> int:
    from .verdict_cost_verification import verify_campaigns

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=("design", "evaluate"))
    for name in ("config", "candidate-grammar", "training-config", "matrix", "registry", "step05-aggregate",
                 "step05-model-dir", "model-dir", "output-dir"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--design", type=Path, help="committed design aggregate, for evaluate")
    parser.add_argument("--jobs", type=int, default=-1)
    args = parser.parse_args(argv)
    runs = (REPO_ROOT / ".runs").resolve()
    if args.output_dir.exists() or not all(path.resolve().is_relative_to(runs)
                                           for path in (args.output_dir, args.model_dir)):
        raise VerdictCostError("The output directory must be new, and both folders must be under .runs")
    code = revision(REPO_ROOT)
    if code["dirty"] is not False:
        raise VerdictCostError("Commit the protocol and code before running")
    started = perf_counter()
    config, grammar = load_config(args.config), vs.load_config(args.candidate_grammar)
    step05 = json.loads(args.step05_aggregate.read_text(encoding="utf-8"))
    hashes = {label: sha256_file(path) for label, path in (
        ("config", args.config), ("candidate_grammar", args.candidate_grammar),
        ("training_config", args.training_config), ("matrix", args.matrix), ("registry", args.registry),
        ("step05_aggregate", args.step05_aggregate))}
    if (any(hashes[key] != step05["input_sha256"][key] for key in ("matrix", "registry"))
            or hashes["training_config"] != step05["input_sha256"]["config"]):
        raise VerdictCostError("Input hash mismatch")
    existing = {}
    for name in ("gradient_boosting", "logistic_regression"):
        path = args.step05_model_dir / f"{name}.joblib"
        hashes[f"model_{name}"] = sha256_file(path)
        if hashes[f"model_{name}"] != step05["models"][name]["model_sha256"]:
            raise VerdictCostError("Step 5 model hash mismatch")
        existing[name] = (joblib.load(path), step05["models"][name]["development"]["threshold"])
    versions, parts = _versions(), load_parts(args.matrix, grammar)
    hardened_path = args.model_dir / "hardened_boosting.joblib"
    if args.stage == "design":
        training = json.loads(args.training_config.read_text(encoding="utf-8"))
        summary, hardened = run_design(config, grammar, training, parts, existing)
        args.output_dir.mkdir(parents=True)
        args.model_dir.mkdir(parents=True)
        joblib.dump(hardened, hardened_path)
        summary["hardened_model_sha256"] = sha256_file(hardened_path)
    else:
        if args.design is None or not committed(args.design):
            raise VerdictCostError("Evaluation needs a committed design aggregate")
        design = json.loads(args.design.read_text(encoding="utf-8"))
        if design["input_sha256"] != hashes or sha256_file(hardened_path) != design["hardened_model_sha256"]:
            raise VerdictCostError("Inputs or the hardened detector differ from the design run")
        hashes["design"] = sha256_file(args.design)
        models = {name: model for name, (model, _) in existing.items()}
        models["hardened_boosting"] = joblib.load(hardened_path)
        summary, traces = run_evaluation(config, grammar, design, parts, models, args.jobs)
        args.output_dir.mkdir(parents=True)
        path = args.output_dir / "private_campaigns.json"
        path.write_text(json.dumps(traces, separators=(",", ":")), encoding="utf-8")
        summary["private_campaigns_sha256"] = sha256_file(path)
        summary["verification"] = verify_campaigns(config, summary, json.loads(path.read_text(encoding="utf-8")))
    summary |= {"versions": versions, "input_sha256": hashes}
    aggregate = args.output_dir / "aggregate.json"
    aggregate.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (args.output_dir / "run_manifest.json").write_text(json.dumps({
        "stage": f"step22_{args.stage}", "created_utc": datetime.now(timezone.utc).isoformat(), "code": code,
        "environment": environment(), "elapsed_seconds": round(perf_counter() - started, 3),
        "aggregate_sha256": sha256_file(aggregate)}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"aggregate": str(aggregate), "checks": summary["checks"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
