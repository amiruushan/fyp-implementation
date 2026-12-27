"""Step 27: confirm the Step 26 rotation result on Phish360.

``rehearsal`` runs the whole study on open pages and applies the opening rule.
It has no option that names the page archives, so it cannot read a reserved page.
``final`` opens the reserved pages, once, and only after a committed rehearsal
that passed with the same settings and code.
``count-earlier-reads`` compares row numbers only and reads no page.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import subprocess
import warnings
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter

import joblib
import numpy as np
from scipy import stats

from . import cue_aware_vector_study as step20
from . import detector_rotation_study as rot
from . import explanations as ex
from . import trained_attacker as ta
from . import vector_studies as vs
from .detector_training import _fit, _metrics, _numeric_model
from .first_cue_loss import pad
from .provenance import environment, revision, sha256_file


class ConfirmationError(ValueError):
    """A protocol, input or sanity check failed."""


class SettingNotPossible(ConfirmationError):
    """A pool or attacker cannot be built under the plan's minimum rules."""


CONFIG_SHA256 = "fca37a0a362966f5a2bc5fdcd4c02299b21832f9634169980e191051b626f282"
REPO_ROOT = Path(__file__).resolve().parents[2]
RUNS = REPO_ROOT / ".runs"
MARKER = RUNS / "step27-reserved-pages-opened.json"
# The rehearsal and the final test must use identical copies of these files.
CODE = tuple(f"src/compphish_impl/{name}.py" for name in (
    "rotation_confirmation", "detector_rotation_study", "cue_aware_vector_study", "explanations", "trained_attacker",
    "vector_studies", "detector_training", "first_cue_loss", "first_cue_verification", "feature_edit_audit"))
ROTATION_ARMS = ("none", "cue", "random_cue", "pool_cue", "identity")
CONTRASTS = {
    "rotation_benefit": {"single_none": 1, "pool_none": -1},
    "cue_gain": {"pool_cue": 1, "pool_none": -1},
    "cue_minus_random_cue": {"pool_cue": 1, "pool_random_cue": -1},
    "pool_cue_gain": {"pool_pool_cue": 1, "pool_none": -1},
    "cue_gain_minus_half_of_benefit": {"pool_cue": 1, "pool_none": -0.5, "single_none": -0.5},
    "random_cue_gain": {"pool_random_cue": 1, "pool_none": -1},
    "identity_gain": {"pool_identity": 1, "pool_none": -1},
    "cue_gain_single_detector": {"single_cue": 1, "single_none": -1},
    "cue_gain_average_detector": {"average_cue": 1, "average_none": -1},
}


def load_config(path: Path) -> dict:
    if sha256_file(path) != CONFIG_SHA256:
        raise ConfirmationError("Configuration differs from the committed Step 27 plan")
    return json.loads(path.read_text(encoding="utf-8"))


def code_hashes() -> dict[str, str]:
    return {name: sha256_file(REPO_ROOT / name) for name in CODE}


def rng_for(seed: int, *parts: object) -> np.random.Generator:
    return np.random.default_rng(vs._seeded_int(seed, *parts))


# --- Pages ------------------------------------------------------------------

def as_part(rows: list[dict], limit: int, seed: int, role: str) -> dict:
    """Keep at most ``limit`` random pages per group."""
    members = defaultdict(list)
    for i, row in enumerate(rows):
        members[row["group"]].append(i)
    kept = []
    for group in sorted(members):
        picked = members[group]
        if len(picked) > limit:
            picked = rng_for(seed, "group_limit", role, group).choice(picked, limit, replace=False).tolist()
        kept += picked
    rows = [rows[i] for i in sorted(kept)]
    X = np.array([row["x"] for row in rows], dtype=float)
    if not np.isfinite(X).all():
        raise ConfirmationError("A page has a non-finite feature")
    return {"X": X, "y": np.array([row["label"] for row in rows], dtype=np.int8),
            "records": [{"group": row["group"]} for row in rows]}


def read_open_pages(path: Path, config: dict) -> dict[str, list[dict]]:
    """The Step 14 feature file. It must hold training and development pages only."""
    rows: dict[str, list[dict]] = {"train": [], "development": []}
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            row = json.loads(line)
            if row["partition"] not in rows:
                raise ConfirmationError("The feature file holds a page outside training and development")
            rows[row["partition"]].append({"group": row["group_id"], "label": int(row["label"]),
                                           "x": row["numeric_features"]})
    check_counts(rows, config)
    return rows


def check_counts(rows: dict[str, list[dict]], config: dict) -> None:
    for role, items in rows.items():
        if [len(items), sum(row["label"] for row in items)] != config["expected_rows"][role]:
            raise ConfirmationError(f"Unexpected number of {role} pages")


def read_reserved_pages(membership_path: Path, legit: Path, phish: Path, config: dict,
                        names: list[str]) -> tuple[list[dict], int]:
    """Extract the twelve features of the reserved pages. Every other page is skipped unread."""
    import pyarrow.parquet as pq
    import tldextract

    from .feature_edit_audit import extract_features

    with membership_path.open(encoding="utf-8") as stream:
        reserved = {row["row_id"]: row for row in map(json.loads, stream) if row["partition"] == "held_out"}
    check_counts({"held_out": [{"label": int(row["label"] == "phish")} for row in reserved.values()]}, config)
    suffix = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, include_psl_private_domains=False)
    rows, seen, unreadable = [], 0, 0
    for label, path in (("legit", legit), ("phish", phish)):
        index = 0
        for batch in pq.ParquetFile(path).iter_batches(batch_size=32, columns=["Class", "URL", "full_html"]):
            for offset in range(batch.num_rows):
                row = reserved.get(f"{label}:{index}")
                index += 1
                if row is None:
                    continue
                source, url, html = (batch.column(k)[offset].as_py() for k in range(3))
                if source != label or row["label"] != label:
                    raise ConfirmationError("A reserved page has another label than in the membership file")
                seen += 1
                try:
                    with warnings.catch_warnings():
                        warnings.simplefilter("ignore")
                        features, _ = extract_features(url, html, suffix)
                    x = [float(features[name]) for name in names]
                    if not all(map(math.isfinite, x)):
                        raise ValueError("Non-finite feature")
                except (ValueError, TypeError):
                    unreadable += 1
                    continue
                rows.append({"group": row["group_id"], "label": int(label == "phish"), "x": x})
    if seen != len(reserved):
        raise ConfirmationError("Some reserved pages were not found")
    return rows, unreadable


def stage_parts(stage: str, rows: dict[str, list[dict]], config: dict) -> dict[str, dict]:
    """Training, development and evaluation pages of one stage, as in the plan's table."""
    seed, limit = config["stages"][stage]["seed"], config["maximum_pages_per_group"]
    if stage == "rehearsal":
        groups = sorted({row["group"] for row in rows["train"]})
        order = rng_for(seed, "fit_share").permutation(len(groups))
        fit = {groups[i] for i in order[:round(config["stages"][stage]["fit_share"] * len(groups))]}
        rows = {"train": [row for row in rows["train"] if row["group"] in fit],
                "development": [row for row in rows["train"] if row["group"] not in fit],
                "evaluation": rows["development"]}
    parts = {role: as_part(rows[role], limit, seed, role) for role in ("train", "development", "evaluation")}
    groups = [{record["group"] for record in part["records"]} for part in parts.values()]
    if len(set.union(*groups)) != sum(map(len, groups)):
        raise ConfirmationError("A connected group is in two parts")
    return parts


# --- Detectors --------------------------------------------------------------

class Average:
    """A detector that averages the scores of a pool."""

    def __init__(self, pool: list[rot.Detector]):
        self.pool, self.threshold = pool, 0.0

    def score(self, X: np.ndarray) -> np.ndarray:
        return np.mean([detector.score(X) for detector in self.pool], axis=0)


def tune(detector, part: dict, config: dict) -> dict:
    """Set the threshold on development pages and return recall and learning groups there."""
    scores = detector.score(part["X"])
    metrics = _metrics(scores, part["y"], config["false_positive_target"])
    detector.threshold = metrics["threshold"]
    found = np.flatnonzero((scores >= detector.threshold) & (part["y"] == 1))
    return {"development_recall": metrics["recall"], "development_fpr": metrics["fpr"],
            "learning_groups": len({part["records"][i]["group"] for i in found})}


def on_evaluation(detector, part: dict) -> dict:
    predicted = detector.score(part["X"]) >= detector.threshold
    return {"evaluation_recall": float(predicted[part["y"] == 1].mean()),
            "evaluation_fpr": float(predicted[part["y"] == 0].mean())}


def usable(report: dict, config: dict) -> bool:
    return (report["development_recall"] >= config["pool"]["minimum_recall"]
            and report["learning_groups"] >= config["pool"]["minimum_learning_groups"])


def fit_pool(parts: dict, setting: dict, config: dict, training: dict, seed: list) -> tuple[list, list[dict]]:
    """Four detectors with random features, or with all features and random training groups."""
    train, name = parts["train"], setting["detector"]
    count, groups = train["X"].shape[1], np.array([record["group"] for record in train["records"]])
    group_names, pool, reports = np.unique(groups), [], []
    for h in range(config["pool"]["detectors"]):
        rng = rng_for(*seed, "detector", h)
        for redraws in range(config["pool"]["maximum_redraws"] + 1):
            rows, features = np.arange(len(groups)), np.arange(count)
            if "row_share" in setting:
                kept = rng.choice(group_names, int(len(group_names) * setting["row_share"]), replace=False)
                rows = np.flatnonzero(np.isin(groups, kept))
            else:
                features = np.sort(rng.choice(count, setting["features_each"], replace=False))
            model = _numeric_model(name, config["detector_params"][name], training)
            _fit(model, train["X"][np.ix_(rows, features)], train["y"][rows])
            detector = rot.Detector(model, features, 0.0)
            report = tune(detector, parts["development"], config)
            if usable(report, config):
                break
        else:
            raise SettingNotPossible("No usable detector was found within the allowed redraws")
        pool.append(detector)
        reports.append({"features": features.tolist(), "redraws": redraws, **report,
                        **on_evaluation(detector, parts["evaluation"])})
    return pool, reports


# --- Attacks ----------------------------------------------------------------

def learning_rows(learn: rot.Served, config: dict, seed: list, detector: int | None) -> tuple[np.ndarray, int]:
    """Learning pages from distinct groups, each served by a random detector or always by the same one.

    If a random service leaves too few detected groups, the service is drawn again.
    """
    size = config["learning_pages"]
    for redraws in range(config["pool"]["maximum_redraws"] + 1):
        rng = rng_for(*seed, "learning", detector, redraws)
        if detector is None:
            chosen = rng.integers(0, config["pool"]["detectors"], learn.page.max() + 1)
            rows = np.flatnonzero(learn.active == chosen[learn.page])
        else:
            rows = np.flatnonzero(learn.active == detector)
        groups = [learn.pages.groups[i] for i in rows]
        if len(set(groups)) >= size:
            return rows[ta.learning_draws(groups, size, 1, int(rng.integers(2**32)))[0]], redraws
        if detector is not None:
            break
    raise SettingNotPossible("Too few learning groups")


def attack(learn: rot.Served, test: rot.Served, explained, rows: np.ndarray, targets: np.ndarray,
           config: dict) -> np.ndarray:
    limit = max(config["query_budgets"])
    policy, _ = ta.fit_attacker(learn.pages.take(rows), explained[0].take(rows), config["primary_queries"])
    return pad(ta.run_attack(policy, test.pages.take(targets), explained[1].take(targets), limit), limit - 1)


def encode(first: list, second: list, width: int):
    joint = ex.as_explanation(first + second, width)
    return joint.take(range(len(first))), joint.take(range(len(first), len(first) + len(second)))


def attack_one(prefix: str, learn: rot.Served, test: rot.Served, config: dict, seed: list, width: int,
               detectors: int) -> dict[str, np.ndarray]:
    """Attacks on known detectors, one at a time, without and with the truthful cue."""
    limit, draws = max(config["query_budgets"]), config["learning_draws"]
    arms = {"none": (ta.no_explanation(len(learn.page)), ta.no_explanation(len(test.page))),
            "cue": encode(learn.cue, test.cue, width)}
    orders = {f"{prefix}_{arm}": np.full((draws, len(test.page), limit - 1), -1, dtype=np.int8) for arm in arms}
    for draw in range(draws):
        for h in range(detectors):
            rows, _ = learning_rows(learn, config, [*seed, prefix, draw], h)
            targets = np.flatnonzero(test.active == h)
            for arm, explained in arms.items():
                orders[f"{prefix}_{arm}"][draw, targets] = attack(learn, test, explained, rows, targets, config)
    return orders


def attack_rotation(learn: rot.Served, test: rot.Served, slots: list[tuple[int, float]], config: dict,
                    seed: list, features: int) -> tuple[dict[str, np.ndarray], int]:
    """Attacks when a hidden random detector serves each page."""
    limit, draws, redrawn = max(config["query_budgets"]), config["learning_draws"], 0
    width, everyone = max(features, config["pool"]["detectors"]), np.arange(len(test.page))
    arms = {"none": (ta.no_explanation(len(learn.page)), ta.no_explanation(len(test.page))),
            "cue": encode(learn.cue, test.cue, width), "pool_cue": encode(learn.pool_cue, test.pool_cue, width),
            "identity": encode([(int(h),) for h in learn.active], [(int(h),) for h in test.active], width)}
    orders = {f"pool_{arm}": np.full((draws, len(test.page), limit - 1), -1, dtype=np.int8) for arm in ROTATION_ARMS}
    for draw in range(draws):
        rows, redraws = learning_rows(learn, config, [*seed, "rotation", draw], None)
        redrawn += redraws
        arms["random_cue"] = encode(*(step20.random_cues(
            side.pages, slots, features, [vs._seeded_int(*seed, "random_cue", draw, k) % 2**32])
            for k, side in enumerate((learn, test))), width)
        for arm in ROTATION_ARMS:
            orders[f"pool_{arm}"][draw] = attack(learn, test, arms[arm], rows, everyone, config)
    return orders, redrawn


def shared_inputs(parts: dict, grammar: dict) -> dict:
    train, names = parts["train"]["X"], [feature["name"] for feature in grammar["features"]]
    return {"slots": step20.candidate_slots(vs.candidate_endpoints(
                train, grammar["features"], grammar["candidate_grammar"]["numeric_quantiles"])),
            "references": vs.reference_values(train, grammar["features"]), "names": names,
            "median": float(np.median(train[:, names.index("url_length")])),
            "minimum": grammar["minimum_positive_score_reduction"]}


def served(pool: list, part: dict, inputs: dict) -> rot.Served:
    return rot.serve(pool, part, inputs["slots"], inputs["references"], inputs["names"], inputs["median"],
                     inputs["minimum"])


def run_pool(parts: dict, setting: dict, config: dict, training: dict, inputs: dict, seed: list) -> dict:
    """Everything about one pool: its detectors, their average, all attacks and a recount."""
    pool, reports = fit_pool(parts, setting, config, training, seed)
    average = Average(pool)
    average_report = tune(average, parts["development"], config)
    if average_report["learning_groups"] < config["learning_pages"]:
        raise SettingNotPossible("The averaged detector finds too few learning groups")
    average_report |= on_evaluation(average, parts["evaluation"])
    features = len(inputs["names"])
    learn, test = (served(pool, parts[role], inputs) for role in ("development", "evaluation"))
    learn_average, test_average = (served([average], parts[role], inputs) for role in ("development", "evaluation"))
    if not len(test.page) or not len(test_average.page):
        raise SettingNotPossible("A pool finds no evaluated phishing page")
    orders, redrawn = attack_rotation(learn, test, inputs["slots"], config, seed, features)
    orders |= attack_one("single", learn, test, config, seed, features, len(pool))
    average_orders = attack_one("average", learn_average, test_average, config, seed, features, 1)
    result = {"detectors": reports, "average": average_report, "service_redraws": redrawn,
              "pool_cue_true": float(test.pool_cue_true.mean()),
              "cue_shown": float(np.mean([bool(cue) for cue in test.cue])),
              "test": test, "test_average": test_average, "orders": orders, "average_orders": average_orders}
    result["replayed_orders"] = recount(test, orders, config) + recount(test_average, average_orders, config)
    return result


def recount(test: rot.Served, orders: dict[str, np.ndarray], config: dict) -> int:
    """Replay every saved order with separate code and compare all success rates."""
    from .first_cue_verification import _replay

    replayed = 0
    for values in orders.values():
        counts = np.zeros((len(config["query_budgets"]), len(test.page)))
        for draw in values:
            for i, order in enumerate(draw):
                queries = _replay(order, test.pages.available[i], test.pages.flips[i], set(), values.shape[2] + 1)
                replayed += 1
                for k, budget in enumerate(config["query_budgets"]):
                    counts[k, i] += 0 < queries <= budget
        for k, budget in enumerate(config["query_budgets"]):
            if not np.allclose(counts[k] / len(values), rot.success(values, test.pages.flips, budget), atol=1e-12):
                raise ConfirmationError("A success rate does not follow from the saved orders")
    return replayed


# --- Summaries --------------------------------------------------------------

def two_intervals(sums: np.ndarray, sizes: np.ndarray, config: dict, seed: int) -> dict:
    """Mean of the pool averages with both planned intervals.

    ``sums`` and ``sizes`` have one row per pool and one column per page group.
    """
    level, replicates = config["interval_level"], config["bootstrap_replicates"]
    pools, groups = sums.shape
    averages, rng = sums.sum(axis=1) / sizes.sum(axis=1), np.random.default_rng(seed)
    estimates = np.empty(replicates)
    for r in range(replicates):
        weight = np.bincount(rng.integers(0, groups, groups), minlength=groups)
        chosen = rng.integers(0, pools, pools)
        estimates[r] = ((sums @ weight) / (sizes @ weight))[chosen].mean()
    tail = (1 - level) / 2
    result = {"points": 100 * float(averages.mean()),
              "resampling_interval": [100 * float(value) for value in np.quantile(estimates, [tail, 1 - tail])],
              "t_interval": None}
    if pools > 1:
        reach = float(stats.t.ppf(1 - tail, pools - 1)) * float(averages.std(ddof=1)) / math.sqrt(pools)
        result["t_interval"] = [100 * (float(averages.mean()) - reach), 100 * (float(averages.mean()) + reach)]
        result["pool_standard_deviation"] = 100 * float(averages.std(ddof=1))
    return result


def ends(contrast: dict) -> tuple[float, float]:
    """The lowest and highest end of both intervals."""
    both = [contrast["resampling_interval"], contrast["t_interval"]]
    return min(low for low, _ in both), max(high for _, high in both)


def by_group(values: np.ndarray, groups: list[str], names: dict[str, int]) -> tuple[np.ndarray, np.ndarray]:
    index = np.array([names[group] for group in groups])
    return np.bincount(index, weights=values, minlength=len(names)), np.bincount(index, minlength=len(names))


def caught(test: rot.Served, rate: np.ndarray, phishing: int, detectors: int) -> np.ndarray:
    """Chance that each phishing page is detected and then not evaded."""
    result = np.zeros(phishing)
    np.add.at(result, test.page, (1 - rate) / detectors)
    return result


def summarise(pools: list[dict], parts: dict, config: dict, seed: int) -> dict:
    phishing = np.flatnonzero(parts["evaluation"]["y"] == 1)
    page_groups = [parts["evaluation"]["records"][i]["group"] for i in phishing]
    names = {group: k for k, group in enumerate(sorted(set(page_groups)))}
    size, result = config["pool"]["detectors"], {"by_queries": {}, "share_still_caught": {}}
    for budget in config["query_budgets"]:
        rates = [{arm: rot.success(orders, item[side].pages.flips, budget)
                  for side, key in (("test", "orders"), ("test_average", "average_orders"))
                  for arm, orders in item[key].items()} for item in pools]
        contrasts = {}
        for label, weights in CONTRASTS.items():
            side = "test_average" if "average_none" in weights else "test"
            cells = [by_group(sum(w * rate[arm] for arm, w in weights.items()), item[side].pages.groups, names)
                     for item, rate in zip(pools, rates)]
            contrasts[label] = {**two_intervals(np.array([c[0] for c in cells]), np.array([c[1] for c in cells]),
                                                config, seed),
                                "by_pool": [100 * float(c[0].sum() / c[1].sum()) for c in cells]}
        result["by_queries"][str(budget)] = {
            "success_percent": {arm: 100 * float(np.mean([rate[arm].mean() for rate in rates])) for arm in rates[0]},
            "contrasts": contrasts}
        if budget == config["primary_queries"]:
            for arm in ("pool_none", "pool_cue", "pool_pool_cue", "average_none", "average_cue"):
                side, share = ("test_average", 1) if arm.startswith("average") else ("test", size)
                cells = [by_group(caught(item[side], rate[arm], len(phishing), share), page_groups, names)
                         for item, rate in zip(pools, rates)]
                result["share_still_caught"][arm] = two_intervals(
                    np.array([c[0] for c in cells]), np.array([c[1] for c in cells]), config, seed)
    result |= {
        "evaluated_groups": len({group for item in pools for group in item["test"].pages.groups}),
        "pairs": sum(len(item["test"].page) for item in pools),
        "replayed_orders": sum(item["replayed_orders"] for item in pools),
        "pools": [{key: item[key] for key in ("detectors", "average", "service_redraws", "pool_cue_true", "cue_shown")}
                  for item in pools]}
    return result


def run_full_detector(name: str, parts: dict, config: dict, training: dict, inputs: dict, seed: int) -> dict:
    """One detector with all features and all training pages."""
    model = _numeric_model(name, config["detector_params"][name], training)
    _fit(model, parts["train"]["X"], parts["train"]["y"])
    detector = rot.Detector(model, np.arange(parts["train"]["X"].shape[1]), 0.0)
    report = tune(detector, parts["development"], config) | on_evaluation(detector, parts["evaluation"])
    learn, test = (served([detector], parts[role], inputs) for role in ("development", "evaluation"))
    if not len(test.page):
        raise SettingNotPossible("The full detector finds no evaluated phishing page")
    orders = attack_one("full", learn, test, config, [seed, "full", name], len(inputs["names"]), 1)
    replayed = recount(test, orders, config)
    phishing = np.flatnonzero(parts["evaluation"]["y"] == 1)
    page_groups = [parts["evaluation"]["records"][i]["group"] for i in phishing]
    names, shares = {group: k for k, group in enumerate(sorted(set(page_groups)))}, {}
    for arm, values in orders.items():
        rate = rot.success(values, test.pages.flips, config["primary_queries"])
        sums, sizes = by_group(caught(test, rate, len(phishing), 1), page_groups, names)
        shares[arm] = {**two_intervals(sums[None], sizes[None], config, seed),
                       "success_percent": 100 * float(rate.mean())}
    return {**report, "share_still_caught": shares, "replayed_orders": replayed}


# --- Fixed rules ------------------------------------------------------------

def judge(settings: dict, config: dict) -> dict:
    """The claims of the plan. Both intervals must lie on the stated side of the margin."""
    margin, first = config["margin_points"], str(config["primary_queries"])

    def above(contrast: dict) -> bool:
        return ends(contrast)[0] > margin

    def below(contrast: dict) -> bool:
        return ends(contrast)[1] < margin

    def reach(contrast: dict) -> str:
        return "yes" if above(contrast) else "no" if below(contrast) else "unclear"
    def side_claim(label: str, budget: str) -> str:
        if "not_possible" in settings[label]:
            return "not_judged"
        return reach(settings[label]["by_queries"][budget]["contrasts"]["cue_gain"])
    if "not_possible" in settings["boosting_half"]:
        return {"1_rotation_protects": "not_judged", "2_truthful_cue_weakens_it": "not_judged",
                "3_pool_cue_does_not": "not_judged", "word": None,
                "4_nine_features": side_claim("boosting_nine", first), "5_two_edited_tries": "not_judged"}
    main = settings["boosting_half"]["by_queries"][first]["contrasts"]
    protects = above(main["rotation_benefit"])
    if not protects:
        second = third = "not_judged"
    else:
        supported = above(main["cue_gain"]) and above(main["cue_minus_random_cue"])
        second = "supported" if supported else "refuted" if below(main["cue_gain"]) else "inconclusive"
        third = "supported" if below(main["pool_cue_gain"]) else "not_supported"
    return {"1_rotation_protects": "supported" if protects else "not_supported",
            "2_truthful_cue_weakens_it": second, "3_pool_cue_does_not": third,
            "word": "undoes" if second == "supported" and ends(main["cue_gain_minus_half_of_benefit"])[0] > 0
                    else "weakens" if second == "supported" else None,
            "4_nine_features": side_claim("boosting_nine", first),
            "5_two_edited_tries": side_claim("boosting_half", "3")}


def opening_rule(settings: dict, claims: dict, config: dict) -> dict:
    main, rule = settings["boosting_half"], config["opening_rule"]
    if "not_possible" in main:
        return {"pools_built": False, "open_reserved_pages": False}
    gain = main["by_queries"][str(config["primary_queries"])]["contrasts"]["cue_gain"]
    low, high = ends(gain)
    checks = {"pools_built": True, "enough_groups": main["evaluated_groups"] >= rule["minimum_groups"],
              "claims_1_and_2_supported": claims["1_rotation_protects"] == claims["2_truthful_cue_weakens_it"]
                                          == "supported",
              "precise_enough": max(gain["points"] - low, high - gain["points"]) <= rule["maximum_reach_points"]}
    return {**checks, "open_reserved_pages": all(checks.values())}


# --- Runs -------------------------------------------------------------------

def run_study(stage: str, parts: dict, config: dict, grammar: dict, training: dict, jobs: int) -> tuple[dict, dict]:
    seed, inputs = config["stages"][stage]["seed"], shared_inputs(parts, grammar)
    settings, private = {}, {}
    for label, setting in config["settings"].items():
        try:
            pools = joblib.Parallel(n_jobs=jobs)(
                joblib.delayed(run_pool)(parts, setting, config, training, inputs, [seed, label, index])
                for index in range(config["pool"]["pools"]))
        except SettingNotPossible as reason:  # reported, and never replaced by another setting
            settings[label] = {"not_possible": str(reason)}
            continue
        settings[label], private[label] = summarise(pools, parts, config, seed), pools
    full = {}
    for name in config["detector_params"]:
        try:
            full[name] = run_full_detector(name, parts, config, training, inputs, seed)
        except SettingNotPossible as reason:
            full[name] = {"not_possible": str(reason)}
    claims = judge(settings, config)
    result = {"stage": stage, "settings": settings, "full_detector": full,
              "claims": claims, "parts": {role: {"pages": len(part["y"]), "phishing": int(part["y"].sum()),
                                                 "groups": len({record["group"] for record in part["records"]})}
                                          for role, part in parts.items()}}
    if stage == "rehearsal":
        result["opening_rule"] = opening_rule(settings, claims, config)
    return result, private


def committed(path: Path) -> bool:
    return subprocess.run(["git", "ls-files", "--error-unmatch", str(path.resolve())], cwd=REPO_ROOT,
                          capture_output=True, check=False).returncode == 0


def check_rehearsal(path: Path, config_path: Path) -> None:
    """The reserved pages may be opened only after a committed, passing rehearsal with this exact code."""
    rehearsal = json.loads(path.read_text(encoding="utf-8"))
    if not committed(path):
        raise ConfirmationError("Commit the rehearsal totals first")
    if rehearsal["stage"] != "rehearsal" or rehearsal["config_sha256"] != sha256_file(config_path):
        raise ConfirmationError("This is not a rehearsal of the present settings")
    if rehearsal["code_sha256"] != code_hashes() or rehearsal["versions"] != step20._versions():
        raise ConfirmationError("The code or its libraries changed since the rehearsal")
    if rehearsal["opening_rule"]["open_reserved_pages"] is not True:
        raise ConfirmationError("The rehearsal did not pass, so the reserved pages stay closed")
    if MARKER.exists():
        raise ConfirmationError("The reserved pages were already opened once")


def count_earlier_reads(older_path: Path, membership_path: Path, pilot_config: Path) -> dict:
    """How many reserved pages Step 12 read under the older split. Uses row numbers only."""
    pilot = json.loads(pilot_config.read_text(encoding="utf-8"))
    current = {row["row_id"]: row["partition"]
               for row in map(json.loads, membership_path.read_text(encoding="utf-8").splitlines())}
    older = [json.loads(line) for line in older_path.read_text(encoding="utf-8").splitlines()]
    if sha256_file(older_path) != pilot["membership_sha256"]:
        raise ConfirmationError("The older membership file changed")
    sampled = set()
    for label in ("legit", "phish"):  # the Step 12 sampling rule
        rows = sorted((row for row in older if row["label"] == label and row["partition"] == "development"),
                      key=lambda row: hashlib.sha256(
                          f"{pilot['sample_seed']}:{row['group_id']}:{row['row_id']}".encode()).hexdigest())
        groups: set[str] = set()
        for row in rows:
            if row["group_id"] not in groups:
                sampled.add(row["row_id"])
                groups.add(row["group_id"])
            if len(groups) == pilot["sample_per_label"]:
                break
    read = {row["row_id"] for row in older if row["partition"] in ("train", "development")}
    reserved = {row_id for row_id, partition in current.items() if partition == "held_out"}
    return {"reserved_pages": len(reserved), "read_in_step_12": len(reserved & read),
            "sampled_pages": len(sampled), "features_computed_in_step_12": len(reserved & sampled)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    options = {"rehearsal": ("config", "candidate-grammar", "training-config", "features", "output-dir"),
               "final": ("config", "candidate-grammar", "training-config", "features", "membership", "legit",
                         "phish", "rehearsal", "output-dir"),
               "count-earlier-reads": ("older-membership", "membership", "pilot-config")}
    for command, names in options.items():
        sub = commands.add_parser(command)
        for name in names:
            sub.add_argument(f"--{name}", type=Path, required=True)
        sub.add_argument("--jobs", type=int, default=-1)
    args = parser.parse_args(argv)
    if args.command == "count-earlier-reads":
        print(json.dumps(count_earlier_reads(args.older_membership, args.membership, args.pilot_config), indent=2))
        return 0

    if args.output_dir.exists() or not args.output_dir.resolve().is_relative_to(RUNS.resolve()):
        raise ConfirmationError("The output directory must be new and under the ignored .runs folder")
    code = revision(REPO_ROOT)
    if code["dirty"] is not False:
        raise ConfirmationError("Commit the plan and code before running")
    started, config = perf_counter(), load_config(args.config)
    inputs = {"training_config": args.training_config, "candidate_grammar": args.candidate_grammar,
              "features": args.features}
    if args.command == "final":
        check_rehearsal(args.rehearsal, args.config)
        inputs |= {"membership": args.membership, "legit": args.legit, "phish": args.phish}
    for label, path in inputs.items():
        if sha256_file(path) != config["input_sha256"][label]:
            raise ConfirmationError(f"Input hash mismatch: {label}")
    grammar = json.loads(args.candidate_grammar.read_text(encoding="utf-8"))
    training = json.loads(args.training_config.read_text(encoding="utf-8"))
    names = [feature["name"] for feature in grammar["features"]]
    if names != training["numeric_feature_whitelist"]:
        raise ConfirmationError("The feature order differs between the two configurations")
    versions, hashes = step20._versions(), code_hashes()
    rows, unreadable = read_open_pages(args.features, config), None
    args.output_dir.mkdir(parents=True)
    if args.command == "final":  # every check has passed, so open the reserved pages
        MARKER.write_text(json.dumps({"opened_utc": datetime.now(timezone.utc).isoformat(), "code": code}) + "\n",
                          encoding="utf-8")
        rows["evaluation"], unreadable = read_reserved_pages(args.membership, args.legit, args.phish, config, names)
        (args.output_dir / "private_reserved_features.json").write_text(json.dumps(rows["evaluation"]),
                                                                        encoding="utf-8")
    result, private = run_study(args.command, stage_parts(args.command, rows, config), config, grammar, training,
                                args.jobs)
    joblib.dump(private, args.output_dir / "private_attacks.joblib", compress=3)
    aggregate = args.output_dir / "aggregate.json"
    aggregate.write_text(json.dumps({
        "schema_version": 1, "step": "step27_rotation_confirmation", "dataset": "Phish360", "config": config,
        "scope": "abstract feature-vector prediction flips; no URL, HTML, or page was edited",
        "config_sha256": sha256_file(args.config), "code_sha256": hashes, "versions": versions,
        "reserved_pages_opened": args.command == "final", "unreadable_reserved_pages": unreadable, **result},
        indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (args.output_dir / "run_manifest.json").write_text(json.dumps({
        "created_utc": datetime.now(timezone.utc).isoformat(), "code": code, "environment": environment(),
        "elapsed_seconds": round(perf_counter() - started, 1), "aggregate_sha256": sha256_file(aggregate)},
        indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"aggregate": str(aggregate), "claims": result["claims"],
                      "opening_rule": result.get("opening_rule")}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
