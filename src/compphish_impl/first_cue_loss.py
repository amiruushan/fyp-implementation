"""Step 25: the largest loss that any single first cue could cause an attacker.

The attacker T learns an order from verdicts and recomputes it after every
failure. A first cue forces one change (or one feature's changes) to be tried
first. T then continues with its own rule, which sees the forced failures.
Every possible first cue is run, so the maximum is exact for the evaluated
pages and learning draws. Nothing here trains a detector or a new attacker.
"""

from __future__ import annotations

import argparse
import json
from collections import Counter
from collections.abc import Callable, Sequence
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
from .attacker_interface import ArmPlan, run_binary_search
from .provenance import environment, revision, sha256_file


class FirstCueError(ValueError):
    """A protocol, input or reproduction check failed."""


CONFIG_SHA256 = "6802bc3c5ce1e4bf7da6d58fe0a6179ace00e6382d04303b5f563b1ea5ab0dba"
REPO_ROOT = Path(__file__).resolve().parents[2]
NONE = -1


def load_config(path: Path) -> dict:
    if sha256_file(path) != CONFIG_SHA256:
        raise FirstCueError("Configuration differs from the committed Step 25 protocol")
    return json.loads(path.read_text(encoding="utf-8"))


@dataclass
class Runs:
    """Every submitted order for one detector. Orders are padded with -1.

    ``base`` has axes (draw, page, try). ``single`` adds an axis for the forced
    candidate and ``block`` one for the feature whose candidates all go first.
    A forced order that is not possible on a page is entirely -1.
    """

    available: np.ndarray      # (pages, candidates) bool
    flips: np.ndarray          # (pages, candidates) bool
    slot_feature: np.ndarray   # (candidates,) feature index
    groups: tuple[str, ...]
    base: np.ndarray
    single: np.ndarray
    block: np.ndarray

    @property
    def chosen(self) -> np.ndarray:
        """T's best candidate within each feature, by draw and page. This is what forced_cue tries."""
        return self.block[..., 0]


# --- Forced orders ----------------------------------------------------------

class OrderedLogistic(ta.CandidateLogistic):
    """The Step 20 logistic learner as a fixed function of the page and its own failures.

    When too few learning pages remain, the learner drops the latest failure.
    Step 20 stores the result by the *set* of failures, so a page can receive a
    model that another page's order of failures produced. Storing it by the
    *order* removes that dependence. Nothing else changes.
    """

    def _model(self, failed: tuple[int, ...]) -> np.ndarray:
        key = tuple(failed[:self.refit_failures])
        if key not in self.models:
            rows = ~np.any(self.pages.flips[:, list(key)], axis=1)
            if key and rows.sum() < self.support:
                self.models[key] = self._model(key[:-1])
            else:
                same_set = next((k for k in self.fitted if set(k) == set(key)), None)
                self.models[key] = self.fitted[key] = (
                    self.fitted[same_set] if same_set is not None else ta.fit_ridge_logistic(
                        self.X[rows], self.pages.flips[rows], self.pages.available[rows], self.ridge))
        return self.models[key]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fitted: dict[tuple[int, ...], np.ndarray] = {}


class FeatureFirst:
    """Try every candidate of the marked feature first, in the learned order, then follow the policy."""

    def __init__(self, policy, marked: np.ndarray):
        self.policy, self.marked = policy, marked

    def scores(self, target: ta.Pages, explanation: ta.Explanation, active: list[int],
               tried: list[list[int]]) -> np.ndarray:
        scores = self.policy.scores(target, explanation, active, tried)
        pending = target.available[active] & self.marked
        for row, i in enumerate(active):
            pending[row, tried[i]] = False
        return np.where(pending.any(axis=1)[:, None] & ~pending, -np.inf, scores)


def pad(orders: Sequence[Sequence[int]], length: int) -> np.ndarray:
    result = np.full((len(orders), length), NONE, dtype=np.int8)
    for row, order in zip(result, orders):
        row[:len(order)] = order
    return result


def enumerate_first_cues(policy, pages: ta.Pages, slot_feature: np.ndarray, features: int,
                         limit: int) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Run one learned policy without a cue and with every possible first cue."""
    nothing = ta.no_explanation(len(pages.facts))
    base = pad(ta.run_attack(policy, pages, nothing, limit), limit - 1)
    single = np.full((len(base), len(slot_feature), limit - 1), NONE, dtype=np.int8)
    block = np.full((len(base), features, limit - 1), NONE, dtype=np.int8)

    def forced(attacker, marked: np.ndarray, first: np.ndarray | None) -> tuple[np.ndarray, np.ndarray]:
        rows = np.flatnonzero(pages.available[:, marked].any(axis=1))
        orders = ta.run_attack(attacker, pages.take(rows), ta.no_explanation(len(rows)), limit,
                               None if first is None else np.tile(first, (len(rows), 1)))
        return rows, pad(orders, limit - 1)
    for k in range(len(slot_feature)):
        marked = np.arange(len(slot_feature)) == k
        rows, orders = forced(policy, marked, marked)
        single[rows, k] = orders
    for j in np.unique(slot_feature):
        marked = slot_feature == j
        rows, orders = forced(FeatureFirst(policy, marked), marked, None)
        block[rows, j] = orders
    return base, single, block


# --- Losses -----------------------------------------------------------------

def queries(orders: np.ndarray, flips: np.ndarray) -> np.ndarray:
    """Queries at the flip, 0 if the page did not flip. The initial verdict is query one."""
    length = (orders != NONE).sum(axis=-1)
    last = np.take_along_axis(orders, np.maximum(length - 1, 0)[..., None], axis=-1)[..., 0]
    page = np.arange(len(flips)).reshape((1, -1) + (1,) * (orders.ndim - 3))
    return np.where((length > 0) & flips[page, np.maximum(last, 0)], length + 1, 0)


def resumed_queries(runs: Runs) -> np.ndarray:
    """Queries for an attacker that tries one forced candidate and then returns to T's own order."""
    base = queries(runs.base, runs.flips)
    candidates = runs.available.shape[1]
    already = np.stack([(runs.base == k).any(axis=-1) for k in range(candidates)], axis=-1)
    later = np.where(base > 0, base, 0)[..., None] + ((base > 0)[..., None] & ~already)
    return np.where(runs.flips[None], 2, later)


def worst(loss: np.ndarray, possible: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    """Largest loss over the last axis, and its position. No possible cue means no loss and -1."""
    masked = np.where(possible, loss, -np.inf)
    some = possible.any(axis=-1)
    return np.where(some, masked.max(axis=-1), 0.0), np.where(some, masked.argmax(axis=-1), NONE)


def worst_losses(loss: np.ndarray, possible: np.ndarray) -> dict[str, np.ndarray]:
    """Per-page worst loss when the cue may, or may not, depend on the learning draw.

    ``loss`` has axes (draw, page, cue) and ``possible`` has axes (page, cue).
    """
    aware = worst(loss, np.broadcast_to(possible, loss.shape))[0]
    blind = worst(loss.mean(axis=0), possible)[0]
    result = {"draw_aware": aware.mean(axis=0), "draw_blind": blind,
              "draw_aware_or_no_cue": np.maximum(aware, 0).mean(axis=0),
              "draw_blind_or_no_cue": np.maximum(blind, 0)}
    if len(loss) > 1:  # choose the cue on half of the draws and score it on the other half
        halves = [loss[0::2].mean(axis=0), loss[1::2].mean(axis=0)]
        scored = []
        for choose, score in (halves, halves[::-1]):
            cue = worst(choose, possible)[1]
            scored.append(np.where(cue == NONE, 0.0, score[np.arange(len(cue)), np.maximum(cue, 0)]))
        result["draw_blind_split_draws"] = np.mean(scored, axis=0)
    return result


def answer(interval: Sequence[float], margin: float) -> str:
    """Could a first cue have cost the attacker the margin? Fixed before the run."""
    low, high = interval
    return "yes" if low >= margin else "no" if high < margin else "unclear"


def summarise(runs: Runs, names: Sequence[str], config: dict, observed: dict[str, np.ndarray],
              nameable: np.ndarray | None = None) -> dict:
    """All reported numbers. ``observed`` holds query counts (draw, page) of arms run with a cue."""
    features = runs.block.shape[2]
    base = queries(runs.base, runs.flips)
    single, block = queries(runs.single, runs.flips), queries(runs.block, runs.flips)
    resumed = resumed_queries(runs)
    has_feature = np.stack([runs.available[:, runs.slot_feature == j].any(axis=1)
                            for j in range(features)], axis=-1)
    if np.any((runs.chosen != NONE) != has_feature[None]):
        raise FirstCueError("A feature with a candidate was not forced")
    pick = np.maximum(runs.chosen, 0).astype(int)

    def of_feature(values: np.ndarray) -> np.ndarray:
        return np.where(has_feature[None], np.take_along_axis(values, pick, axis=-1), 0)
    variants = {"feature": (of_feature(single), has_feature), "candidate": (single, runs.available),
                "whole_feature": (block, has_feature)}
    if nameable is not None:
        if np.any(nameable & ~has_feature):
            raise FirstCueError("A nameable feature has no candidate change")
        variants["nameable_feature"] = (of_feature(single), nameable)
    boot = config["bootstrap"]

    def compare(values: np.ndarray) -> dict:
        full = ta.contrast(np.asarray(values, float), runs.groups, boot["seed"], boot["replicates"],
                           config["interval_level"], config["margin_points"])
        return {"points": full["difference_points"], "interval_points": full["interval_points"]}

    by_budget = {}
    for budget in config["query_budgets"]:
        normal = ta.flipped_by(base, budget)

        def loss_of(values: np.ndarray) -> np.ndarray:
            return normal[..., None].astype(float) - ta.flipped_by(values, budget)
        losses = {label: worst_losses(loss_of(values), possible)
                  for label, (values, possible) in variants.items()}
        room = normal.astype(float) - ta.flipped_by(base, budget - 1)
        resumed_loss = loss_of(resumed)
        if np.any((resumed_loss > room[..., None]) & runs.available[None]):
            raise FirstCueError("A resuming attacker lost more than the displacement room")
        resumed_worst = worst_losses(loss_of(of_feature(resumed)), has_feature)["draw_aware"]
        single_loss = np.where(runs.available[None], loss_of(single), 0)
        report = {
            "attacker_success_percent": 100 * float(normal.mean()),
            "worst_loss": {label: {kind: compare(values) for kind, values in kinds.items()}
                           for label, kinds in losses.items()},
            "displacement_room_one_try": compare(room.mean(axis=0)),
            "worst_loss_if_resuming": compare(resumed_worst),
            "extra_loss_from_recomputing": compare(losses["feature"]["draw_aware"] - resumed_worst),
            "share_of_page_draws_beyond_displacement_room": float(
                (single_loss > room[..., None]).any(axis=-1).mean()),
            "observed": {}}
        ceiling = worst(loss_of(of_feature(single)), np.broadcast_to(has_feature, runs.chosen.shape))[0]
        for label, values in observed.items():
            seen = normal.astype(float) - ta.flipped_by(values, budget)
            if np.any(seen > np.maximum(ceiling, 0)):
                raise FirstCueError(f"{label} lost more than the worst first cue")
            report["observed"][label] = {
                "loss": compare(seen.mean(axis=0)),
                "worst_minus_observed": compare(losses["feature"]["draw_aware_or_no_cue"] - seen.mean(axis=0))}
        by_budget[str(budget)] = report

    primary = config["primary_queries"]
    answers = {f"{label}:{kind}": answer(value["interval_points"], config["margin_points"])
               for label, kinds in by_budget[str(primary)]["worst_loss"].items()
               for kind, value in kinds.items()}
    primary_loss = (ta.flipped_by(base, primary)[..., None].astype(float)
                    - ta.flipped_by(of_feature(single), primary)).mean(axis=0)
    value, position = worst(primary_loss, has_feature)
    costly = Counter(names[j] for j in position[value > 0])
    return {"pages": len(runs.groups), "groups": len(set(runs.groups)), "draws": len(runs.base),
            "pages_without_any_cue": int((~has_feature.any(axis=1)).sum()),
            "mean_features_with_a_change": float(has_feature.sum(axis=1).mean()),
            "mean_candidates": float(runs.available.sum(axis=1).mean()),
            "by_queries": by_budget, "five_point_answers": answers,
            "main_answer": answers[f"{config['primary_cue_set']}:draw_aware"],
            "worst_feature_pages_at_primary": dict(sorted(costly.items())),
            "largest_single_feature_share_of_pages": (max(costly.values()) / len(value) if costly else 0.0)}


def fixed_order_check(pages: ta.Pages, slot_feature: np.ndarray, features: int, budgets: list[int]) -> dict:
    """For a fixed order, no enumerated loss may exceed D_k(q) on any page."""
    base, single, block = enumerate_first_cues(ta.FixedOrder(), pages, slot_feature, features, max(budgets))
    base_q, single_q, block_q = (queries(orders[None], pages.flips)[0] for orders in (base, single, block))
    sizes = np.stack([pages.available[:, slot_feature == j].sum(axis=1) for j in range(features)], axis=-1)
    checked = 0
    for budget in budgets:
        normal = ta.flipped_by(base_q, budget).astype(int)
        for forced, tries, possible in ((single_q, np.ones_like(single_q), pages.available),
                                        (block_q, sizes, sizes > 0)):
            room = normal[:, None] - ((base_q[:, None] > 0) & (base_q[:, None] <= budget - tries))
            loss = normal[:, None] - ta.flipped_by(forced, budget)
            if np.any((loss > room) & possible):
                raise FirstCueError("A fixed order lost more than its displacement room")
            checked += int(possible.sum())
    return {"passed": True, "page_cue_budget_cases": checked}


def same_rate(name: str, mine: float, published: float, tolerance: float) -> None:
    if abs(mine - published) > tolerance:
        raise FirstCueError(f"{name} does not reproduce the published value")


# --- CompPhish feature vectors ----------------------------------------------

def _vector_draw(pages: ta.Pages, test: ta.Pages, index: list[int], budget: int, slot_feature: np.ndarray,
                 features: int, limit: int, named_first: np.ndarray):
    learn, unseen = pages.take(index), ta.no_explanation(len(index))
    nothing = ta.no_explanation(len(test.facts))
    published = []
    for first in (None, named_first):  # exactly the two Step 20 arms, each with a newly fitted attacker
        policy, _ = ta.fit_attacker(learn, unseen, budget)
        published.append(ta.queries_to_flip(test, ta.run_attack(policy, test, nothing, limit, first)))
    rule = OrderedLogistic(learn, unseen) if isinstance(policy, ta.CandidateLogistic) else policy
    return policy.name, *published, *enumerate_first_cues(rule, test, slot_feature, features, limit)


def vector_runs(setting: step20.Setting, features: int, old: dict, named_first: np.ndarray,
                jobs: int) -> tuple[Runs, Counter, dict[str, np.ndarray]]:
    """Refit the Step 20 attacker on its own learning draws and run every first cue."""
    slot_feature = np.array([j for j, _ in setting.slots])
    draws = ta.learning_draws(setting.learn.groups, old["learning_pages"], old["learning_draws"],
                              old["learning_seed"])
    results = joblib.Parallel(n_jobs=jobs)(
        joblib.delayed(_vector_draw)(setting.learn, setting.test, index, old["primary_queries"],
                                     slot_feature, features, max(old["query_budgets"]), named_first) for index in draws)
    learners, none, forced, base, single, block = zip(*results)
    return (Runs(setting.test.available, setting.test.flips, slot_feature, setting.test.groups,
                 np.stack(base), np.stack(single), np.stack(block)), Counter(learners),
            {"trained_none": np.stack(none), "forced_cue": np.stack(forced)})


def run_vectors(config: dict, step20_config: Path, grammar_path: Path, matrix: Path, registry: Path,
                model_dir: Path, jobs: int) -> tuple[dict, dict[str, Runs], dict[str, dict]]:
    old, grammar = step20.load_config(step20_config), vs.load_config(grammar_path)
    versions = step20._versions()
    if old["query_budgets"] != config["query_budgets"] or old["primary_queries"] != config["primary_queries"]:
        raise FirstCueError("Query limits differ from Step 20")
    step05_path, step20_path = (REPO_ROOT / config["published_inputs"][key] for key in ("step05", "step20"))
    step05 = json.loads(step05_path.read_text(encoding="utf-8"))
    published = json.loads(step20_path.read_text(encoding="utf-8"))
    hashes = {"matrix": sha256_file(matrix), "registry": sha256_file(registry)}
    if any(hashes[key] != step05["input_sha256"][key] for key in hashes):
        raise FirstCueError("Matrix or registry hash mismatch")
    hashes |= {"step05": sha256_file(step05_path), "step20": sha256_file(step20_path)}
    records = vs.read_matrix(matrix, [feature["name"] for feature in grammar["features"]])
    parts = vs.partition(records, {record["serial"]: record["split"] for record in records},
                         vs.SPLIT_NAMES["original"], grammar["studies"]["first_available"]["expected_rows"])

    prepared = {}
    for name in vs.MODELS:  # every published rate must be reproduced before any worst cue is summarised
        path = model_dir / f"{name}.joblib"
        hashes[f"model_{name}"] = sha256_file(path)
        if hashes[f"model_{name}"] != step05["models"][name]["model_sha256"]:
            raise FirstCueError("Step 5 model hash mismatch")
        setting, info = step20.build_setting(joblib.load(path), step05["models"][name]["development"]["threshold"],
                                             parts, old, grammar)
        features = len(info["names"])
        slot_feature = np.array([j for j, _ in setting.slots])
        has_feature = np.stack([setting.test.available[:, slot_feature == j].any(axis=1)
                                for j in range(features)], axis=-1)
        reductions = vs.score_reductions(setting.score, setting.X_test, info["references"])
        eligible = has_feature & (setting.X_test != info["references"])
        minimum = grammar["minimum_positive_score_reduction"]
        named = ex.ranked_cues(reductions, eligible, 1, minimum)
        cue = np.array([features_named[0] if features_named else NONE for features_named in named])
        runs, learners, saved_arms = vector_runs(setting, features, old,
                                                 step20.cue_first(named, setting.slots), jobs)
        base, single = queries(runs.base, runs.flips), queries(runs.single, runs.flips)
        forced = base.copy()
        cued = np.flatnonzero(cue != NONE)
        first = runs.chosen[:, cued, cue[cued]].astype(int)
        forced[:, cued] = np.take_along_axis(single[:, cued], first[..., None], axis=-1)[..., 0]
        arms = published["detectors"][name]["arms"]
        if dict(learners) != arms["trained_none"]["learners"]:
            raise FirstCueError("The learners differ from Step 20")
        for budget in config["query_budgets"]:
            for arm, values in saved_arms.items():
                same_rate(f"{name} {arm} at {budget}", 100 * float(ta.flipped_by(values, budget).mean()),
                          arms[arm]["success_percent"][str(budget)], config["reproduction_tolerance_points"])
        check = fixed_order_check(setting.test, runs.slot_feature, features, config["query_budgets"])
        rule = {arm: {"page_draws_with_other_query_count": int((mine != saved_arms[arm]).sum()),
                      "success_percent": {str(b): 100 * float(ta.flipped_by(mine, b).mean())
                                          for b in config["query_budgets"]},
                      "published_success_percent": {str(b): arms[arm]["success_percent"][str(b)]
                                                    for b in config["query_budgets"]}}
                for arm, mine in (("trained_none", base), ("forced_cue", forced))}
        prepared[name] = (runs, info["names"], {"forced_cue": forced}, eligible & (reductions > minimum),
                          check, rule)
    detectors, private, seen = {}, {}, {}
    for name, (runs, names, observed, nameable, check, rule) in prepared.items():
        detectors[name] = {**summarise(runs, names, config, observed, nameable), "fixed_order_check": check,
                           "order_keyed_rule_against_step20": rule,
                           "mean_nameable_features": float(nameable.sum(axis=1).mean())}
        private[name], seen[name] = runs, {**observed, "nameable": nameable}
    return {"versions": versions, "input_sha256": hashes, "settings": detectors}, private, seen


# --- Source edits -----------------------------------------------------------

@dataclass
class SourcePage:
    """One detected page with its edits, saved verdicts and the learned order for its context."""

    group: str
    ids: tuple[str, ...]
    target: dict[str, str]            # edit -> feature
    still_positive: dict[str, bool]   # edit -> verdict after the edit
    prior: Callable
    cues: dict[str, str | None]       # arm -> cued feature


def feature_first_prior(prior: Callable, block: set[str]) -> Callable:
    """Rank one feature's untried edits above all others, in the learned order."""
    def rank(remaining: tuple[str, ...], history: tuple[tuple[str, bool], ...]) -> dict[str, float]:
        scores = prior(remaining, history)
        if block & set(remaining):
            return {edit: value if edit in block else -1.0 for edit, value in scores.items()}
        return scores
    return rank


def source_runs(pages: list[SourcePage], features: Sequence[str], limit: int) -> tuple[Runs, dict[str, np.ndarray]]:
    """T, every single first edit, every whole feature, and the arms that used a cue."""
    edits = sorted({edit for page in pages for edit in page.ids})
    column = {edit: k for k, edit in enumerate(edits)}
    owner = {edit: feature for page in pages for edit, feature in page.target.items()}
    shape = (1, len(pages))
    base = np.full((*shape, limit - 1), NONE, dtype=np.int8)
    single = np.full((*shape, len(edits), limit - 1), NONE, dtype=np.int8)
    block = np.full((*shape, len(features), limit - 1), NONE, dtype=np.int8)
    available, flips = np.zeros((len(pages), len(edits)), bool), np.zeros((len(pages), len(edits)), bool)
    for i, page in enumerate(pages):
        def attack(prior: Callable, first: str | None = None) -> list[int]:
            trace = run_binary_search(ArmPlan("cue", page.ids, None, first), True, limit,
                                      page.still_positive.__getitem__, prior)
            return [column[edit] for edit, _ in trace.history]
        for edit in page.ids:
            available[i, column[edit]] = True
            flips[i, column[edit]] = not page.still_positive[edit]
        base[0, i] = pad([attack(page.prior)], limit - 1)[0]
        for edit in page.ids:
            single[0, i, column[edit]] = pad([attack(page.prior, edit)], limit - 1)[0]
        for j, feature in enumerate(features):
            members = {edit for edit in page.ids if page.target[edit] == feature}
            if members:
                block[0, i, j] = pad([attack(feature_first_prior(page.prior, members))], limit - 1)[0]
    runs = Runs(available, flips, np.array([features.index(owner[edit]) for edit in edits]),
                tuple(page.group for page in pages), base, single, block)
    without, with_one = queries(base, flips), queries(single, flips)
    observed = {}
    for arm in (pages[0].cues if pages else {}):
        observed[arm] = without.copy()
        for i, page in enumerate(pages):
            if page.cues[arm] is not None:
                observed[arm][0, i] = with_one[0, i, block[0, i, features.index(page.cues[arm]), 0]]
    return runs, observed


def check_source(name: str, runs: Runs, observed: dict[str, np.ndarray], published: dict[str, dict],
                 budgets: list[int]) -> None:
    """T, M and policy B must give exactly the published flip counts at every limit."""
    values = {"T": queries(runs.base, runs.flips), **observed}
    for arm, counts in published.items():
        for budget in budgets:
            if int(ta.flipped_by(values[arm], budget).sum()) != counts[str(budget)]["successes"]:
                raise FirstCueError(f"{name} {arm} at {budget} does not reproduce the published count")


def compphish_source_pages(state: list[dict]) -> list[SourcePage]:
    owners = {"path": "no_of_slashes_inpath", "query": "num_query_params", "image": "no_of_images",
              "title": "has_missing_title"}
    pages = []
    for row in state:
        target = {edit: owners[edit.split("_")[0]] for edit in row["candidate_ids"]}
        if set(target.values()) != set(row["target_to_edit"]):
            raise FirstCueError("Edit names do not match their features")
        pages.append(SourcePage(row["group"], row["candidate_ids"], target, row["outcomes"], row["prior"],
                                {"M": row["M_cue_feature"]}))
    return pages


def phish360_source_pages(name: str, state: dict, bounded: dict | None) -> list[SourcePage]:
    """Development pages only. ``bounded`` is the Step 18 policy configuration, for policy B."""
    from .attack_development import _context, _evaluate_candidates, fit_binary_prior
    from .cue_audit import TARGETS
    from .phish360_bounded_cue import choose_cue

    model = state["models"][name]
    rows = model["rows"]
    proposals = {row["index"]: row["candidates"] for row in rows}
    scored = [index for index, candidates in proposals.items() if candidates]
    outcomes = _evaluate_candidates(name, model["model"], model["threshold"], scored, proposals)
    priors, pages = {}, []
    for row in rows:
        context = _context({"numeric": row["row"]["numeric_features"]}, state["url_length_median"],
                           state["feature_names"])
        if context not in priors:
            priors[context] = fit_binary_prior(model["profiles"], context)
        target = {item["id"]: item["target"] for item in row["candidates"]}
        cues = {"M": row["cues"]["M"]}
        if bounded is not None:
            feasible = tuple(feature for feature in TARGETS if feature in target.values())
            cues["B"] = choose_cue(feasible, row["target_to_edit"], model["profiles"], context, bounded)["feature"]
        pages.append(SourcePage(row["row"]["group_id"], tuple(target), target,
                                outcomes.get(row["index"], {}), priors[context], cues))
    return pages


def run_sources(config: dict, args: argparse.Namespace) -> tuple[dict, dict[str, Runs], dict[str, dict]]:
    from .attack_development import run_development
    from .cue_audit import MODELS, TARGETS
    from .phish360_bounded_cue import load_config as load_bounded
    from .phish360_dev_attacks import run_phish360_development_attacks

    versions = step20._versions()
    manifests = {key: REPO_ROOT / path for key, path in config["published_inputs"].items()}
    published = {key: json.loads(path.read_text(encoding="utf-8")) for key, path in manifests.items()}
    budgets, limit, features = config["query_budgets"], max(config["query_budgets"]), list(TARGETS)
    prepared: dict[str, tuple] = {}

    replay, _, state = run_development(args.step07_config, args.matrix, args.registry, manifests["step05"],
                                       manifests["step06"], args.step06_plans, args.step05_model_dir,
                                       args.raw_dir, collect_evaluator_state=True)
    replay = json.loads(json.dumps(replay))
    if any(replay[key] != published["step07"][key] for key in replay):
        raise FirstCueError("Step 7 does not reproduce its public aggregate")
    for name in MODELS:
        arms = published["step07"]["models"][name]["arms"]
        prepared[f"compphish:{name}"] = (compphish_source_pages(state[name]), {"T": arms["V"], "M": arms["M"]})

    replay, _, state = run_phish360_development_attacks(
        args.step15_config, manifests["step14"], args.registry, args.feature_cache, args.development_scores,
        args.step14_model_dir, args.phish, collect_evaluator_state=True)
    expected = {key: value for key, value in published["step15"].items() if key != "private_attack_traces_sha256"}
    if json.loads(json.dumps(replay)) != expected:
        raise FirstCueError("Step 15 does not reproduce its public aggregate")
    bounded = load_bounded(args.step18_config)
    for name in MODELS:
        arms = published["step15"]["models"][name]["arms"]
        counts = {"T": arms["V"], "M": arms["M"]}
        if name == bounded["model"]:
            counts["B"] = published["step18"]["B_arms"]
        prepared[f"phish360_development:{name}"] = (
            phish360_source_pages(name, state, bounded if name == bounded["model"] else None), counts)

    done = {}
    for name, (pages, counts) in prepared.items():
        runs, observed = source_runs(pages, features, limit)
        check_source(name, runs, observed, counts, budgets)
        done[name] = (runs, observed)
    return ({"versions": versions, "input_sha256": {key: sha256_file(path) for key, path in manifests.items()},
             "settings": {name: summarise(runs, features, config, observed)
                          for name, (runs, observed) in done.items()}},
            {name: runs for name, (runs, _) in done.items()}, {name: observed for name, (_, observed) in done.items()})


def main(argv: list[str] | None = None) -> int:
    from .first_cue_verification import verify_first_cues

    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="part", required=True)
    needed = {"vectors": ("step20-config", "candidate-grammar", "matrix", "registry", "step05-model-dir"),
              "sources": ("step07-config", "matrix", "registry", "step06-plans", "step05-model-dir", "raw-dir",
                          "step15-config", "step18-config", "feature-cache", "development-scores",
                          "step14-model-dir", "phish")}
    for part, names in needed.items():
        command = commands.add_parser(part)
        for name in ("config", *names, "output-dir"):
            command.add_argument(f"--{name}", type=Path, required=True)
        command.add_argument("--jobs", type=int, default=-1)
    args = parser.parse_args(argv)
    if args.output_dir.exists() or not args.output_dir.resolve().is_relative_to((REPO_ROOT / ".runs").resolve()):
        raise FirstCueError("The output directory must be new and under the ignored .runs folder")
    code = revision(REPO_ROOT)
    if code["dirty"] is not False:
        raise FirstCueError("Commit the protocol and code before running")
    started = perf_counter()
    config = load_config(args.config)
    result, private, observed = (
        run_vectors(config, args.step20_config, args.candidate_grammar, args.matrix, args.registry,
                    args.step05_model_dir, args.jobs) if args.part == "vectors" else run_sources(config, args))
    summary = {"schema_version": 1, "stage": f"step25_first_cue_loss_{args.part}", "status": config["status"],
               "config_sha256": sha256_file(args.config), "margin_points": config["margin_points"],
               "primary_queries": config["primary_queries"], "bootstrap": config["bootstrap"],
               "interval_level": config["interval_level"], "phish360_reserved_opened": False, **result}
    args.output_dir.mkdir(parents=True)
    checks = {}
    for name, runs in private.items():
        path = args.output_dir / f"private_{name.replace(':', '_')}.npz"
        np.savez_compressed(path, available=runs.available, flips=runs.flips, slot_feature=runs.slot_feature,
                            groups=np.array(runs.groups), base=runs.base, single=runs.single, block=runs.block,
                            **{f"observed_{arm}": values for arm, values in observed[name].items()})
        with np.load(path) as saved:
            checks[name] = verify_first_cues(dict(saved), summary["settings"][name])
    summary["verification"] = checks
    aggregate = args.output_dir / "aggregate.json"
    aggregate.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (args.output_dir / "run_manifest.json").write_text(json.dumps({
        "stage": summary["stage"], "created_utc": datetime.now(timezone.utc).isoformat(), "code": code,
        "environment": environment(), "elapsed_seconds": round(perf_counter() - started, 3),
        "aggregate_sha256": sha256_file(aggregate)}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"aggregate": str(aggregate), "verification": checks}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
