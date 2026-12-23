"""Step 23: the Step 22 comparison again, with the same rules for every attacker.

Step 22 let each attacker choose its own query limit and rejected limits that
missed a target, which treated the attackers unequally. Here all attackers have
one fixed limit and learning weight, and attack the same fixed number of pages,
so no campaign can run out of pages. Real cues are compared with random cues.

This is a post hoc analysis: the same pages were already evaluated in Step 22.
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
from .detector_training import _versions
from .phish360_cue_aware_study import committed
from .provenance import environment, revision, sha256_file
from .trained_attacker import label_result
from .verdict_cost_study import base_view, cued_parts, hinted_view, load_parts, saving


class FollowupError(ValueError):
    """A protocol, input or sanity check failed."""


CONFIG_SHA256 = "cee4eaf066f70f7276f1532bec45e79af4e93705a5770c3fdf519d7bea4a3d5f"
REPO_ROOT = Path(__file__).resolve().parents[2]
BATCH = 20
REAL = ("one_cue", "top_three", "shap_three", "lime_three")


def load_config(path: Path) -> dict:
    if sha256_file(path) != CONFIG_SHA256:
        raise FollowupError("Configuration differs from the committed Step 23 protocol")
    return json.loads(path.read_text(encoding="utf-8"))


def random_features(available: np.ndarray, slots: list[tuple[int, float]], count: int,
                    seed: list[int]) -> list[tuple[int, ...]]:
    """Up to ``count`` different random features with a candidate change, for every page."""
    rng, slot_feature = np.random.default_rng(seed), np.array([j for j, _ in slots])
    result = []
    for row in available:
        options = np.unique(slot_feature[row])
        result.append(tuple(int(j) for j in rng.choice(options, min(count, len(options)), replace=False)))
    return result


def run_views(views: list[vc.CampaignPages], orders: np.ndarray, setting: vc.Setting) -> tuple[np.ndarray, np.ndarray]:
    """Verdicts and flips of every campaign over all of its pages. Cue draws share the orders evenly."""
    totals, flips = np.zeros(len(orders), dtype=int), np.zeros(len(orders), dtype=int)
    for v, view in enumerate(views):
        totals[v::len(views)], flips[v::len(views)], _ = vc.run_campaigns(
            view, orders[v::len(views)], setting, orders.shape[1] + 1)
    return totals, flips


def verdicts_per_flip(totals: np.ndarray, flips: np.ndarray) -> float:
    if not flips.sum():
        raise FollowupError("No page was flipped")
    return float(totals.sum() / flips.sum())


def cue_uses(limit: int, strength: float) -> list[vc.Setting]:
    """The four ways to use an explanation. The first one ignores it."""
    return [vc.Setting(limit, strength, *use) for use in product((False, True), repeat=2)]


def show(view: vc.CampaignPages, cued: list[tuple], use: vc.Setting) -> list[vc.CampaignPages]:
    return [vc.with_explanation(view, order, key, use) for order, key in cued]


def choose_use(view: vc.CampaignPages, cued: list[tuple], orders: np.ndarray, uses: list[vc.Setting]) -> vc.Setting:
    """The cheapest use on development pages. Ties keep the simpler one."""
    return min(uses, key=lambda use: verdicts_per_flip(*run_views(show(view, cued, use), orders, use)))


def _resampled(views: dict, uses: dict, groups, config: dict, start: int, stop: int) -> list[dict]:
    count, pages = config["page_orders"], config["pages_per_campaign"]
    orders = np.vstack([vc.page_orders(groups, count, np.random.default_rng([config["bootstrap"]["seed"], b]),
                                       True)[:, :pages] for b in range(start, stop)])
    result: list[dict] = [{} for _ in range(start, stop)]
    for arm, view in views.items():
        totals, flips = (values.reshape(-1, count) for values in run_views(view, orders, uses[arm]))
        for row, verdicts, flipped in zip(result, totals, flips):
            row[arm] = verdicts_per_flip(verdicts, flipped)
    return result


def study_detector(name: str, model, info: dict, config: dict, grammar: dict, parts: dict, figa: tuple,
                   jobs: int) -> tuple[dict, dict]:
    setting, facts = step20.build_setting(model, info["threshold"], parts, config, grammar)
    slots, features, main = setting.slots, len(facts["names"]), name == config["main_detector"]
    kind = "logistic_regression" if name == "logistic_regression" else "gradient_boosting"
    lists = step20.explain(setting, kind, model, parts["train"]["X"], facts, config, grammar)["lists"]
    roles = {"development": (setting.learn, setting.X_learn, "development_seed"),
             "final": (setting.test, setting.X_test, "final_seed")}
    views = {role: base_view(pages, X, slots, figa) for role, (pages, X, _) in roles.items()}
    orders = {role: vc.page_orders(pages.groups, config["page_orders"], np.random.default_rng(config[seed]))
              [:, :config["pages_per_campaign"]] for role, (pages, _, seed) in roles.items()}
    if any(order.shape[1] != config["pages_per_campaign"] for order in orders.values()):
        raise FollowupError("Too few page groups for one campaign")

    def draws(count: int, seed: int) -> dict:
        return {role: [cued_parts(random_features(pages.available, slots, count, [seed, count, draw, side]),
                                  views[role], slots, features) for draw in range(config["random_cue_draws"])]
                for side, (role, (pages, _, _)) in enumerate(roles.items())}
    cued = {arm: {role: [cued_parts(cues, views[role], slots, features)] for role, cues in zip(roles, lists[arm])}
            for arm in REAL}
    cued |= {"random_cue": draws(1, config["random_cue_seed"]), "random_three": draws(3, config["random_cue_seed"])}

    limit, strength = config["page_query_limit"], info["no_cue_setting"]["strength"]
    options = cue_uses(limit, strength)
    uses = {arm: choose_use(views["development"], by_role["development"], orders["development"], options)
            for arm, by_role in cued.items()}
    uses |= {"none": options[0], "perfect_hint": options[0]}

    # Placebo: another set of random cues must cost about the same as the first. Development pages only.
    placebo = {}
    for arm, count in (("random_cue", 1), ("random_three", 3)):
        other = draws(count, config["placebo_seed"])["development"]
        use = choose_use(views["development"], other, orders["development"], options)
        costs = [verdicts_per_flip(*run_views(show(views["development"], cues, chosen), orders["development"], chosen))
                 for cues, chosen in ((other, use), (cued[arm]["development"], uses[arm]))]
        placebo[arm] = saving(*costs)
    summary = {"role": "main" if main else "secondary", "learning_strength": strength,
               "placebo_saving_percent": placebo,
               "placebo_passed": all(abs(value) <= config["placebo_limit_percent"] for value in placebo.values())}
    if main and not summary["placebo_passed"]:
        return summary, {}

    final = {"none": [views["final"]], "perfect_hint": [hinted_view(views["final"])],
             **{arm: show(views["final"], by_role["final"], uses[arm]) for arm, by_role in cued.items()}}
    results = {arm: run_views(final[arm], orders["final"], uses[arm]) for arm in final}
    costs = {arm: verdicts_per_flip(*result) for arm, result in results.items()}
    others = {str(other): {arm: verdicts_per_flip(*run_views(
        final[arm], orders["final"], replace(uses[arm], page_limit=other))) for arm in final}
        for other in config["other_query_limits"]}
    pairs = config["contrasts"] + config["descriptive_contrasts"]
    summary |= {
        "final_pages": len(setting.test.groups), "final_groups": len(set(setting.test.groups)),
        "arms": {arm: {"use": asdict(uses[arm]), "verdicts_per_flip": costs[arm],
                       "mean_flips": float(results[arm][1].mean()), "mean_verdicts": float(results[arm][0].mean())}
                 for arm in final},
        "savings_percent": {f"{a}_against_{b}": saving(costs[a], costs[b]) for a, b in pairs},
        "verdicts_per_flip_at_other_limits": others}
    if not main:
        return summary, {}
    tested = {arm: final[arm] for arm in ("none", *dict.fromkeys(arm for pair in config["contrasts"] for arm in pair))}
    replicates = config["bootstrap"]["replicates"]
    done = joblib.Parallel(n_jobs=jobs)(joblib.delayed(_resampled)(
        tested, {arm: uses[arm] for arm in tested}, setting.test.groups, config, start, min(start + BATCH, replicates))
        for start in range(0, replicates, BATCH))
    resampled = [row for batch in done for row in batch]
    tail = (1 - config["interval_level"]) / 2
    summary["contrasts"] = {}
    for a, b in pairs:
        interval = [float(value) for value in np.quantile(
            [saving(row[a], row[b]) for row in resampled], [tail, 1 - tail])]
        estimate = summary["savings_percent"][f"{a}_against_{b}"]
        summary["contrasts"][f"{a}_against_{b}"] = {
            "role": "main" if [a, b] in config["contrasts"] else "descriptive", "saving_percent": estimate,
            "interval_percent": interval, "interval_level": config["interval_level"],
            "label": label_result(estimate, interval, config["margin_percent"])}
    trace = {"candidates": len(slots), "context": setting.test.context.tolist(),
             "groups": list(setting.test.groups), "serials": setting.serials,
             "available": [np.flatnonzero(row).tolist() for row in setting.test.available],
             "flips": [np.flatnonzero(row).tolist() for row in setting.test.flips],
             "page_orders": orders["final"].tolist(), "resampled": resampled,
             "arms": {arm: {"views": [{"order": view.order.tolist(), "key": view.key.tolist()} for view in final[arm]],
                            "verdicts": results[arm][0].tolist(), "flipped": results[arm][1].tolist()}
                      for arm in tested}}
    return summary, trace


def run_followup(config: dict, grammar: dict, design: dict, parts: dict, models: dict, jobs: int) -> tuple[dict, dict]:
    figa = step20.figa_direction(parts["development"]["X"], parts["development"]["y"], config["figa"]["forest_seed"])
    names = [config["main_detector"], *(name for name in design["detectors"] if name != config["main_detector"])]
    detectors, trace = {}, {}
    for name in names:
        detectors[name], found = study_detector(name, models[name], design["detectors"][name], config, grammar,
                                                parts, figa, jobs)
        trace = trace or found
        if name == config["main_detector"] and not found:
            break  # the placebo check failed, so no final page is evaluated
    return {"schema_version": 1, "dataset": config["dataset"], "status": config["status"],
            "scope": "abstract feature-vector prediction flips; no URL, HTML, or page was edited",
            "page_query_limit": config["page_query_limit"], "pages_per_campaign": config["pages_per_campaign"],
            "margin_percent": config["margin_percent"], "detectors": detectors,
            "placebo_passed": bool(trace), "phish360_opened": False}, trace


def main(argv: list[str] | None = None) -> int:
    from .verdict_cost_verification import verify_followup

    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("config", "candidate-grammar", "matrix", "registry", "step05-model-dir", "model-dir",
                 "design", "output-dir"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=-1)
    args = parser.parse_args(argv)
    if args.output_dir.exists() or not args.output_dir.resolve().is_relative_to((REPO_ROOT / ".runs").resolve()):
        raise FollowupError("The output directory must be new and under the ignored .runs folder")
    code = revision(REPO_ROOT)
    if code["dirty"] is not False or not committed(args.design):
        raise FollowupError("Commit the protocol, code and Step 22 design before running")
    started = perf_counter()
    config, grammar = load_config(args.config), vs.load_config(args.candidate_grammar)
    design = json.loads(args.design.read_text(encoding="utf-8"))
    hashes = {label: sha256_file(path) for label, path in (
        ("candidate_grammar", args.candidate_grammar), ("matrix", args.matrix), ("registry", args.registry))}
    models = {}
    for name, folder in (("hardened_boosting", args.model_dir), ("gradient_boosting", args.step05_model_dir),
                         ("logistic_regression", args.step05_model_dir)):
        path = folder / f"{name}.joblib"
        hashes[f"model_{name}"] = sha256_file(path)
        models[name] = joblib.load(path) if hashes[f"model_{name}"] == {
            **design["input_sha256"], "model_hardened_boosting": design["hardened_model_sha256"]}[f"model_{name}"] else None
    if None in models.values() or any(hashes[key] != design["input_sha256"][key]
                                      for key in ("candidate_grammar", "matrix", "registry")):
        raise FollowupError("Inputs differ from the Step 22 design run")
    hashes |= {"config": sha256_file(args.config), "design": sha256_file(args.design)}
    versions = _versions()
    summary, trace = run_followup(config, grammar, design, load_parts(args.matrix, grammar), models, args.jobs)
    args.output_dir.mkdir(parents=True)
    if trace:
        path = args.output_dir / "private_campaigns.json"
        path.write_text(json.dumps(trace, separators=(",", ":")), encoding="utf-8")
        summary["private_campaigns_sha256"] = sha256_file(path)
        summary["verification"] = verify_followup(config, summary, json.loads(path.read_text(encoding="utf-8")))
    summary |= {"versions": versions, "input_sha256": hashes}
    aggregate = args.output_dir / "aggregate.json"
    aggregate.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (args.output_dir / "run_manifest.json").write_text(json.dumps({
        "stage": "step23_verdict_cost_followup", "created_utc": datetime.now(timezone.utc).isoformat(), "code": code,
        "environment": environment(), "elapsed_seconds": round(perf_counter() - started, 3),
        "aggregate_sha256": sha256_file(aggregate)}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"aggregate": str(aggregate), "placebo_passed": summary["placebo_passed"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
