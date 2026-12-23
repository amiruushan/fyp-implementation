"""Step 21: does a truthful cue help a verdict-trained attacker on edited Phish360 pages?

``design`` refits the detectors on three quarters of the training groups. The
other quarter sets the detector thresholds and is where the attacker learns, so
the attacker never learns from a detector's own training pages. It then
estimates the room for an effect on those pages only.

``evaluate`` runs once on the development partition, and only when the
committed design passed its checks. No held-out page is parsed, scored or used.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter

import joblib
import numpy as np
import tldextract
from sklearn.compose import ColumnTransformer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from . import explanations as ex
from . import source_edits as se
from . import trained_attacker as ta
from .cue_audit import _model_inputs, _reference_values
from .cue_aware_vector_study import Setting, page_context, run_trained, success_rates
from .detector_training import _fit, _metrics, _numeric_model
from .phish360_dev_attacks import _read_selected_html
from .phish360_training import FEATURE_NAMES, _versions
from .provenance import environment, revision, sha256_file


class SourceStudyError(ValueError):
    """A protocol, input or sanity check failed."""


CONFIG_SHA256 = "e60ca99bf664012a395d881fdf3d4a82b2b3718e1c0c777649cab87d1cbd8cc8"
EDITS_SHA256 = {  # every committed version of the edit list
    1: "6e64b6e0584e6890beb087eaeef99261d180d2495c682663a84b7e0ab114f9d4",
    2: "846d8cb709ef3e194d68a4be766571532fb1a92896543a812404768fb593b12c",
}
REPO_ROOT = Path(__file__).resolve().parents[2]
NAMES = list(FEATURE_NAMES)
CUES = [*NAMES, "url_wording"]
WORDING = len(NAMES)


def load_settings(config_path: Path, edits_path: Path) -> tuple[dict, dict]:
    if sha256_file(config_path) != CONFIG_SHA256 or sha256_file(edits_path) not in EDITS_SHA256.values():
        raise SourceStudyError("Configuration or edit list differs from the committed Step 21 protocol")
    return tuple(json.loads(path.read_text(encoding="utf-8")) for path in (config_path, edits_path))


def read_rows(path: Path, partition: str) -> list[dict]:
    """Rows of one partition from the Step 14 cache, which holds no held-out row."""
    rows = []
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            row = json.loads(line)
            if row["partition"] not in {"train", "development"}:
                raise SourceStudyError("Unexpected partition in the Step 14 cache")
            if row["partition"] == partition:
                rows.append(row)
    return rows


def split_training(rows: list[dict], share: float, seed: str) -> tuple[list[dict], list[dict]]:
    """Give a fixed share of the training groups to the attacker and the rest to the detector."""
    groups = sorted({row["group_id"] for row in rows},
                    key=lambda group: hashlib.sha256(f"{seed}:{group}".encode()).hexdigest())
    attacker = set(groups[:round(share * len(groups))])
    return ([row for row in rows if row["group_id"] not in attacker],
            [row for row in rows if row["group_id"] in attacker])


def _arrays(rows: list[dict]) -> tuple[np.ndarray, list[str], np.ndarray]:
    return (np.asarray([row["numeric_features"] for row in rows], dtype=float), [row["url"] for row in rows],
            np.asarray([row["label"] for row in rows], dtype=np.int8))


def fit_detector(name: str, params: dict, rows: list[dict], step14_config: dict, seed: int):
    """Refit one Step 14 detector family with its already selected settings."""
    X, urls, y = _arrays(rows)
    if name != "url_char_numeric":
        model = _numeric_model(name, params, {**step14_config, "seed": seed})
    else:
        char = step14_config["url_char_numeric"]
        model = Pipeline([
            ("features", ColumnTransformer([
                ("numeric", StandardScaler(), list(range(len(NAMES)))),
                ("url_chars", TfidfVectorizer(
                    analyzer="char", ngram_range=tuple(char["ngram_range"]), min_df=char["min_df"],
                    max_features=char["max_features"], sublinear_tf=char["sublinear_tf"]), len(NAMES))],
                sparse_threshold=1.0)),
            ("classifier", LogisticRegression(C=params["C"], solver=char["solver"],
                                              max_iter=char["max_iter"], random_state=seed))])
    _fit(model, _model_inputs(name, X, urls), y)
    return model


def detector_scores(name: str, model, X: np.ndarray, urls: list[str]) -> np.ndarray:
    values = model.predict_proba(_model_inputs(name, X, urls))[:, 1]
    if not np.isfinite(values).all():
        raise SourceStudyError("Detector produced non-finite scores")
    return values


def wording_contribution(model, urls: list[str]) -> np.ndarray:
    """The part of the detector's log-odds that comes from URL character sequences."""
    weights = model[-1].coef_[0]
    return model[0].named_transformers_["url_chars"].transform(urls) @ weights[len(NAMES):]


def cue_reductions(name: str, model, X: np.ndarray, urls: list[str], references: np.ndarray,
                   wording_reference: float | None) -> np.ndarray:
    """Score reduction when one cue is set to its detector-training median or mode."""
    base = detector_scores(name, model, X, urls)
    result = np.zeros((len(X), len(CUES)))
    for j in range(len(NAMES)):
        changed = X.copy()
        changed[:, j] = references[j]
        result[:, j] = base - detector_scores(name, model, changed, urls)
    if wording_reference is not None:
        shift = wording_reference - wording_contribution(model, urls)
        logit = model.decision_function(_model_inputs(name, X, urls)) + shift
        result[:, WORDING] = base - 1 / (1 + np.exp(-logit))
    return result


def _page_batch(batch: list[tuple[str, str]], edits: list[dict]) -> list:
    suffix = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, include_psl_private_domains=False)
    return [se.page_candidates(url, html, edits, NAMES, suffix) for url, html in batch]


def build_candidates(rows: list[dict], phish_path: Path, edits: list[dict], jobs: int) -> dict[str, list]:
    """Edited URL and features for every page and edit, after checking the archived source."""
    htmls = _read_selected_html(phish_path, {row["row_id"] for row in rows}, {row["row_id"]: row for row in rows})
    batches = [rows[start:start + 10] for start in range(0, len(rows), 10)]
    done = joblib.Parallel(n_jobs=jobs)(
        joblib.delayed(_page_batch)([(row["url"], htmls[row["row_id"]]) for row in batch], edits)
        for batch in batches)
    result = {}
    for row, (baseline, candidates) in zip(rows, (page for batch in done for page in batch), strict=True):
        if not np.allclose(baseline, row["numeric_features"], rtol=0, atol=1e-9):
            raise SourceStudyError("Page source differs from the Step 14 features")
        result[row["row_id"]] = candidates
    return result


def attacker_pages(name: str, model, threshold: float, rows: list[dict], candidates: dict[str, list],
                   count: int, median_length: float) -> ta.Pages:
    X = np.asarray([row["numeric_features"] for row in rows], dtype=float)
    available = np.array([[item is not None for item in candidates[row["row_id"]]] for row in rows]
                         ).reshape(len(rows), count)
    flips = np.zeros_like(available)
    items = [candidates[rows[i]["row_id"]][k] for i, k in np.argwhere(available)]
    if items:
        flips[available] = detector_scores(name, model, np.asarray([item["numeric"] for item in items]),
                                           [item["url"] for item in items]) < threshold
    return ta.Pages(X, page_context(X, NAMES, median_length), available, flips,
                    tuple(row["group_id"] for row in rows))


def answerable(pages: ta.Pages, targets: np.ndarray, uses_wording: bool) -> np.ndarray:
    """Which cues each page's available edits could act on."""
    result = (pages.available.astype(int) @ targets.astype(int)) > 0
    result[:, WORDING] &= uses_wording
    return result


def model_cues(name: str, model, rows: list[dict], pages: ta.Pages, targets: np.ndarray,
               info: dict, minimum: float, count: int) -> list[tuple[int, ...]]:
    X, urls, _ = _arrays(rows)
    reductions = cue_reductions(name, model, X, urls, np.asarray(info["references"]), info["wording_reference"])
    eligible = answerable(pages, targets, info["wording_reference"] is not None)
    eligible[:, :len(NAMES)] &= X != np.asarray(info["references"])
    return ex.ranked_cues(reductions, eligible, count, minimum)


def learning_setup(learn: ta.Pages, config: dict) -> tuple[list[list[int]], int]:
    size = min(config["learning_pages"], len(set(learn.groups)))
    return ta.learning_draws(learn.groups, size, config["learning_draws"], config["learning_seed"]), size


def room_on_learning_pages(learn: ta.Pages, cues: list[tuple[int, ...]], config: dict, jobs: int) -> dict:
    """Largest possible gain over the trained attacker, using only its own pages."""
    draws, size = learning_setup(learn, config)
    budget, nothing = config["primary_queries"], ta.no_explanation(len(learn.facts))
    fitted = joblib.Parallel(n_jobs=jobs)(joblib.delayed(ta.cross_validated_success)(
        learner, learn.take(index), nothing.take(index), budget) for index in draws for learner in ta.LEARNERS)
    trained = float(np.mean(np.reshape(fitted, (len(draws), -1)).max(axis=1)))
    fixed = ta.flipped_by(ta.queries_to_flip(learn, ta.run_attack(ta.FixedOrder(), learn, nothing, budget)), budget)
    reachable = learn.flips.any(axis=1)
    hint = float(np.mean([reachable[index].mean() for index in draws]))
    return {"learning_pages_per_draw": size, "trained_success_percent": 100 * trained,
            "fixed_order_success_percent": 100 * float(np.mean([fixed[index].mean() for index in draws])),
            "perfect_hint_success_percent": 100 * hint, "room_points": 100 * (hint - trained),
            "cue_coverage": float(np.mean([bool(cue) for cue in cues])),
            "edits_available_per_page": {f.__name__: float(f(learn.available.sum(axis=1)))
                                         for f in (np.min, np.median, np.max)}}


def edit_diagnostics(name: str, model, learn: ta.Pages, rows: list[dict], candidates: dict[str, list],
                     edits: list[dict]) -> dict:
    """Why there is, or is not, room: how few edits account for all flips on the learning pages."""
    ids = [edit["id"] for edit in edits]
    left, cover = learn.flips.any(axis=1), []
    reachable = int(left.sum())
    while left.any():
        best = int(learn.flips[left].sum(axis=0).argmax())
        left &= ~learn.flips[:, best]
        cover.append({"edit": ids[best], "pages_flipped_so_far": reachable - int(left.sum())})
    strongest = dict.fromkeys(ids, 0)
    for row in rows:
        items = [(k, item) for k, item in enumerate(candidates[row["row_id"]]) if item is not None]
        if items:
            scores = detector_scores(name, model, np.asarray([item["numeric"] for _, item in items]),
                                     [item["url"] for _, item in items])
            strongest[ids[items[int(scores.argmin())][0]]] += 1
    return {"reachable_pages": reachable, "smallest_cover_greedy": cover,
            "flips_per_edit": dict(zip(ids, learn.flips.sum(axis=0).tolist())),
            "pages_where_edit_lowers_score_most": {key: value for key, value in strongest.items() if value}}


def _checked_inputs(config: dict, step14_path: Path, features_path: Path, phish_path: Path,
                    registry_path: Path) -> dict:
    hashes = {"step14_aggregate": sha256_file(step14_path)}
    if hashes["step14_aggregate"] != config["step14_aggregate_sha256"]:
        raise SourceStudyError("Step 14 aggregate changed")
    step14 = json.loads(step14_path.read_text(encoding="utf-8"))
    for label, path, expected in (("features", features_path, step14["private_feature_cache_sha256"]),
                                  ("phish", phish_path, step14["input_sha256"]["phish"]),
                                  ("registry", registry_path, step14["input_sha256"]["poc_registry"])):
        hashes[label] = sha256_file(path)
        if hashes[label] != expected:
            raise SourceStudyError(f"Input hash mismatch: {label}")
    if step14["held_out_rows_scored"] != 0:
        raise SourceStudyError("Held-out rows were scored earlier")
    return hashes


def run_design(config: dict, edits_spec: dict, step14_config: dict, registry: dict, features_path: Path,
               phish_path: Path, model_dir: Path, jobs: int) -> dict:
    """Refit detectors, build the edit list and estimate the room, on training pages only."""
    fit_rows, attacker_rows = split_training(read_rows(features_path, "train"),
                                             config["attacker_share_of_training_groups"], config["split_seed"])
    benign = [row for row in attacker_rows if row["label"] == 0]
    words = edits_spec["words"].get("list") or se.benign_words(
        [row["url"] for row in benign], [row["group_id"] for row in benign], edits_spec["words"]["count"])
    edits = se.edit_list(edits_spec, words)
    targets = se.edit_targets(edits, CUES)
    X_fit, urls_fit, _ = _arrays(fit_rows)
    X, urls, y = _arrays(attacker_rows)
    references = _reference_values(X_fit, NAMES, registry)
    median_length = float(np.median(X_fit[:, NAMES.index("url_length")]))
    model_dir.mkdir(parents=True)
    fitted, detected = {}, {}
    for name, params in config["detectors"].items():
        model = fit_detector(name, params, fit_rows, step14_config, config["detector_seed"])
        scores = detector_scores(name, model, X, urls)
        metrics = _metrics(scores, y, config["attacker_share_fpr_target"])
        fitted[name] = (model, metrics)
        detected[name] = [row for row, score in zip(attacker_rows, scores)
                          if row["label"] == 1 and score >= metrics["threshold"]]
    selected = {row["row_id"]: row for rows in detected.values() for row in rows}
    candidates = build_candidates(list(selected.values()), phish_path, edits, jobs)
    detectors = {}
    for name, (model, metrics) in fitted.items():
        joblib.dump(model, model_dir / f"{name}.joblib")
        info = {"threshold": metrics["threshold"], "references": references.tolist(),
                "wording_reference": (float(np.median(wording_contribution(model, urls_fit)))
                                      if name == "url_char_numeric" else None)}
        learn = attacker_pages(name, model, metrics["threshold"], detected[name], candidates,
                               len(edits), median_length)
        summary = {**info, "model_sha256": sha256_file(model_dir / f"{name}.joblib"),
                   "attacker_share_metrics": metrics, "detected_pages": len(learn.facts),
                   "detected_groups": len(set(learn.groups))}
        if summary["detected_groups"] >= config["minimum_learning_pages"]:
            cues = model_cues(name, model, detected[name], learn, targets, info,
                              config["minimum_positive_score_reduction"], 1)
            summary["room"] = room_on_learning_pages(learn, cues, config, jobs)
            summary["edit_diagnostics"] = edit_diagnostics(
                name, model, learn, detected[name], candidates, edits)
        detectors[name] = summary
    main, gates = detectors[config["main_detector"]], config["gates"]
    room = main.get("room")
    checks = {"enough_learning_groups": room is not None}
    if room is not None:
        checks |= {"room": room["room_points"] >= gates["minimum_room_points"],
                   "cue_coverage": room["cue_coverage"] >= gates["minimum_cue_coverage"],
                   "trained_beats_fixed_order":
                       room["trained_success_percent"] > room["fixed_order_success_percent"]}
    return {"schema_version": 1, "stage": "design", "dataset": "Phish360", "status": config["status"],
            "rows": {"detector": len(fit_rows), "attacker_share": len(attacker_rows)},
            "groups": {"detector": len({row["group_id"] for row in fit_rows}),
                       "attacker_share": len({row["group_id"] for row in attacker_rows})},
            "words": words, "edits": edits, "url_length_median": median_length, "detectors": detectors,
            "checks": checks, "design_passed": all(checks.values()),
            "development_rows_scored": 0, "held_out_rows_used": 0}


def study_detector(name: str, model, info: dict, rows: dict[str, list[dict]], candidates: dict[str, list],
                   design: dict, config: dict, jobs: int) -> tuple[dict, list[dict], list[dict]]:
    edits, budget, budgets = design["edits"], config["primary_queries"], config["query_budgets"]
    targets = se.edit_targets(edits, CUES)
    learn, test = (attacker_pages(name, model, info["threshold"], rows[role], candidates, len(edits),
                                  design["url_length_median"]) for role in ("learn", "test"))
    setting = Setting(None, info["threshold"], [], learn, test, learn.facts, test.facts,
                      [row["row_id"] for row in rows["test"]])
    draws, size = learning_setup(learn, config)
    nothing = (ta.no_explanation(len(learn.facts)), ta.no_explanation(len(test.facts)))
    ranked = [model_cues(name, model, rows[role], pages, targets, info,
                         config["minimum_positive_score_reduction"], 3)
              for role, pages in (("learn", learn), ("test", test))]

    def encode(pair) -> tuple[ta.Explanation, ta.Explanation]:
        joint = ex.as_explanation([*pair[0], *pair[1]], len(CUES))
        return joint.take(range(len(learn.facts))), joint.take(range(len(learn.facts), len(joint.keys)))

    fixed = ta.run_attack(ta.FixedOrder(), test, nothing[1], max(budgets))
    arms = {"untrained_none": [{"tried": fixed, "queries": ta.queries_to_flip(test, fixed)}],
            "trained_none": run_trained(setting, nothing, draws, config, jobs),
            "trained_one_cue": run_trained(
                setting, encode([[cue[:1] for cue in cues] for cues in ranked]), draws, config, jobs),
            "trained_top_three": run_trained(setting, encode(ranked), draws, config, jobs)}
    named = np.array([targets[:, cue[0]] if cue else np.zeros(len(edits), bool) for cue in ranked[1]])
    arms["forced_cue"] = run_trained(setting, nothing, draws, config, jobs, named)

    options = [answerable(pages, targets, info["wording_reference"] is not None) for pages in (learn, test)]
    pairs, repeated = [], []
    for draw, index in enumerate(draws):
        for repeat in range(config["random_cue_draws"] // len(draws)):
            rngs = [np.random.default_rng([config["random_cue_seed"], draw, repeat, side]) for side in (0, 1)]
            pairs.append(encode([[(int(rng.choice(np.flatnonzero(row))),) if row.any() else ()
                                  for row in allowed] for rng, allowed in zip(rngs, options)]))
            repeated.append(index)
    arms["trained_random_cue"] = run_trained(setting, pairs, repeated, config, jobs)

    reachable, hint = test.flips.any(axis=1), np.zeros_like(test.flips)
    hint[reachable, test.flips[reachable].argmax(axis=1)] = True
    arms["perfect_hint"] = run_trained(setting, nothing, draws, config, jobs, hint)
    if not all(np.array_equal(run["queries"] == 2, reachable) for run in arms["perfect_hint"]):
        raise SourceStudyError("The perfect hint missed a reachable page")

    rates = {arm: success_rates(runs, budget) for arm, runs in arms.items()}
    contrasts = {f"{arm}_minus_{other}": ta.contrast(
        rates[arm] - rates[other], test.groups, config["bootstrap"]["seed"], config["bootstrap"]["replicates"],
        config["interval_level"], config["margin_points"]) for arm, other in CONTRASTS}
    room = 100 * float((rates["perfect_hint"] - rates["trained_none"]).mean())
    coverage, groups = float(np.mean([bool(cue) for cue in ranked[1]])), len(set(test.groups))
    gates = config["gates"]
    summary = {
        "role": "main" if name == config["main_detector"] else "secondary",
        "detected": {"learning_pages": len(learn.facts), "learning_groups": len(set(learn.groups)),
                     "learning_pages_per_draw": size, "evaluated_pages": len(test.facts), "evaluated_groups": groups},
        "arms": {arm: {"draws": len(runs), "success_percent": {
                     str(b): 100 * float(success_rates(runs, b).mean()) for b in budgets},
                     **({"learners": {key: sum(run["learner"] == key for run in runs)
                                      for key in sorted({run["learner"] for run in runs})}}
                        if "learner" in runs[0] else {})} for arm, runs in arms.items()},
        "contrasts": contrasts, "cue_coverage": coverage,
        "cue_counts": {CUES[j]: sum(cue[:1] == (j,) for cue in ranked[1]) for j in range(len(CUES))},
        "room_points": room,
        "checks": {"room": room >= gates["minimum_room_points"], "groups": groups >= gates["minimum_groups"],
                   "cue_coverage": coverage >= gates["minimum_cue_coverage"]}}
    pages = [{"model": name, "row_id": row["row_id"], "group": row["group_id"],
              "available": np.flatnonzero(test.available[i]).tolist(),
              "flips": np.flatnonzero(test.flips[i]).tolist(), "cues": list(ranked[1][i])}
             for i, row in enumerate(rows["test"])]
    orders = [{"model": name, "arm": arm, "draw": draw, "tried": run["tried"]}
              for arm, runs in arms.items() for draw, run in enumerate(runs)]
    return summary, pages, orders


MAIN_CONTRAST = "trained_one_cue_minus_trained_none"
CONTRASTS = (("trained_one_cue", "trained_none"), ("trained_random_cue", "trained_none"),
             ("trained_top_three", "trained_none"), ("trained_one_cue", "trained_random_cue"),
             ("trained_top_three", "trained_one_cue"), ("forced_cue", "trained_none"))


def run_evaluation(config: dict, design: dict, features_path: Path, phish_path: Path, model_dir: Path,
                   jobs: int) -> tuple[dict, list[dict], list[dict]]:
    if design["design_passed"] is not True:
        raise SourceStudyError("The design did not pass its checks, so the development pages stay unused")
    _, attacker_rows = split_training(read_rows(features_path, "train"),
                                      config["attacker_share_of_training_groups"], config["split_seed"])
    development = read_rows(features_path, "development")
    if {row["group_id"] for row in attacker_rows} & {row["group_id"] for row in development}:
        raise SourceStudyError("Attacker and development groups overlap")
    models, selected, metrics, skipped = {}, {}, {}, []
    for name, info in design["detectors"].items():
        if "room" not in info:
            skipped.append(name)
            continue
        path = model_dir / f"{name}.joblib"
        if sha256_file(path) != info["model_sha256"]:
            raise SourceStudyError("Refitted detector changed")
        models[name] = joblib.load(path)
        selected[name] = {}
        for role, rows in (("learn", attacker_rows), ("test", development)):
            X, urls, y = _arrays(rows)
            verdicts = detector_scores(name, models[name], X, urls) >= info["threshold"]
            selected[name][role] = [row for row, verdict in zip(rows, verdicts) if row["label"] == 1 and verdict]
        if len(selected[name]["learn"]) != info["detected_pages"]:
            raise SourceStudyError("Learning pages differ from the design")
        metrics[name] = {"recall": float(verdicts[y == 1].mean()), "fpr": float(verdicts[y == 0].mean()),
                         "phishing_pages": int((y == 1).sum()), "benign_pages": int((y == 0).sum())}
    union = {row["row_id"]: row for roles in selected.values() for rows in roles.values() for row in rows}
    candidates = build_candidates(list(union.values()), phish_path, design["edits"], jobs)
    detectors, pages, orders = {}, [], []
    for name, model in models.items():
        summary, page_rows, order_rows = study_detector(
            name, model, design["detectors"][name], selected[name], candidates, design, config, jobs)
        detectors[name] = {**summary, "development_metrics": metrics[name]}
        pages += page_rows
        orders += order_rows
    main = detectors[config["main_detector"]]
    main["checks"]["recall"] = main["development_metrics"]["recall"] >= config["gates"]["minimum_recall"]
    return ({"schema_version": 1, "stage": "evaluate", "dataset": "Phish360", "status": config["status"],
             "scope": "offline source edits of archived pages; no page was requested, rendered or tested for function",
             "primary_queries": config["primary_queries"], "margin_points": config["margin_points"],
             "detectors": detectors, "skipped_detectors": skipped,
             "main_result": main["contrasts"][MAIN_CONTRAST], "checks_passed": all(main["checks"].values()),
             "held_out_rows_used": 0}, pages, orders)


def committed(path: Path) -> bool:
    """True when the file is tracked by git. The checkout is separately required to be clean."""
    return subprocess.run(["git", "ls-files", "--error-unmatch", str(path.resolve())], cwd=REPO_ROOT,
                          capture_output=True, check=False).returncode == 0


def main(argv: list[str] | None = None) -> int:
    from .cue_aware_verification import verify_source_run

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=("design", "evaluate"))
    for name in ("config", "edits", "step14-config", "step14-aggregate", "registry", "features",
                 "phish", "model-dir", "output-dir"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--design", type=Path, help="committed design aggregate, for evaluate")
    parser.add_argument("--jobs", type=int, default=-1)
    args = parser.parse_args(argv)
    runs = (REPO_ROOT / ".runs").resolve()
    if args.output_dir.exists() or not all(path.resolve().is_relative_to(runs)
                                           for path in (args.output_dir, args.model_dir)):
        raise SourceStudyError("The output directory must be new, and both folders must be under .runs")
    code = revision(REPO_ROOT)
    if code["dirty"] is not False:
        raise SourceStudyError("Commit the protocol and code before running")
    started = perf_counter()
    config, spec = load_settings(args.config, args.edits)
    versions = _versions()
    hashes = {"config": sha256_file(args.config), "edits": sha256_file(args.edits),
              **_checked_inputs(config, args.step14_aggregate, args.features, args.phish, args.registry)}
    if args.stage == "design":
        step14_config = json.loads(args.step14_config.read_text(encoding="utf-8"))
        hashes["step14_config"] = sha256_file(args.step14_config)
        summary = run_design(config, spec, step14_config, json.loads(args.registry.read_text(encoding="utf-8")),
                             args.features, args.phish, args.model_dir, args.jobs)
        args.output_dir.mkdir(parents=True)
    else:
        if args.design is None or not committed(args.design):
            raise SourceStudyError("Evaluation needs a committed design aggregate")
        design = json.loads(args.design.read_text(encoding="utf-8"))
        if any(design["input_sha256"][key] != value for key, value in hashes.items()):
            raise SourceStudyError("Inputs differ from the design run")
        hashes["design"] = sha256_file(args.design)
        summary, pages, orders = run_evaluation(config, design, args.features, args.phish, args.model_dir, args.jobs)
        args.output_dir.mkdir(parents=True)
        saved = {}
        for label, rows in (("pages", pages), ("orders", orders)):
            path = args.output_dir / f"private_{label}.jsonl"
            path.write_text("".join(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n" for row in rows),
                            encoding="utf-8")
            summary[f"private_{label}_sha256"] = sha256_file(path)
            saved[label] = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        summary["verification"] = verify_source_run(config, summary, saved["pages"], saved["orders"])
    summary |= {"versions": versions, "input_sha256": hashes}
    aggregate = args.output_dir / "aggregate.json"
    aggregate.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (args.output_dir / "run_manifest.json").write_text(json.dumps({
        "stage": f"step21_{args.stage}", "created_utc": datetime.now(timezone.utc).isoformat(), "code": code,
        "environment": environment(), "elapsed_seconds": round(perf_counter() - started, 3),
        "aggregate_sha256": sha256_file(aggregate)}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"aggregate": str(aggregate), "passed": summary.get("design_passed", summary.get("checks_passed"))}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
