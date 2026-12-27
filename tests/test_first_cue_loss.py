"""Made-up-data checks of the Step 25 worst first cue."""

import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import numpy as np

from compphish_impl import cue_aware_vector_study as step20
from compphish_impl import first_cue_loss as fc
from compphish_impl import trained_attacker as ta
from compphish_impl import vector_studies as vs
from compphish_impl.attack_development import fit_binary_prior
from compphish_impl.attacker_interface import make_plan, run_binary_search
from compphish_impl.phish360_bounded_cue import load_config as load_bounded
from compphish_impl.first_cue_verification import FirstCueVerificationError, verify_first_cues
from tests import test_cue_aware_vector_study as step20_test
from tests import test_vector_studies as step19

ROOT = fc.REPO_ROOT
CONFIG = fc.load_config(ROOT / "configs/first_cue_loss_v1.json")
CONFIG["bootstrap"] = {**CONFIG["bootstrap"], "replicates": 200}


def pages_from(patterns, copies, available=None):
    flips = np.repeat(np.array(patterns, bool), copies, axis=0)
    count = len(flips)
    return ta.Pages(np.zeros((count, 1)), np.zeros(count, int),
                    np.ones_like(flips) if available is None else available, flips,
                    tuple(f"g{i}" for i in range(count)))


def runs_for(policy, pages, slot_feature, features, limit=20):
    orders = fc.enumerate_first_cues(policy, pages, slot_feature, features, limit)
    return fc.Runs(pages.available, pages.flips, slot_feature, pages.groups, *(x[None] for x in orders))


def random_pages(seed, count=80, candidates=7):
    rng = np.random.default_rng(seed)
    available = rng.random((count, candidates)) < 0.8
    flips = available & (rng.random((count, candidates)) < rng.uniform(0.05, 0.5, candidates))
    return ta.Pages(rng.normal(size=(count, 2)), rng.integers(0, 2, count), available, flips,
                    tuple(f"g{i // 2}" for i in range(count)))


class LossTests(unittest.TestCase):
    def test_adaptive_attacker_can_lose_more_than_displacement_room(self):
        # Table S10 of the paper: changes a to e, ten equally common patterns.
        patterns = [[letter in flipped for letter in "abcde"] for flipped in
                    ("cde", "", "d", "ae", "abe", "bd", "e", "e", "ad", "ad")]
        pages = pages_from(patterns, 20)
        policy = ta.VerdictTable(pages, ta.no_explanation(len(pages.facts)))
        runs = runs_for(policy, pages, np.arange(5), 5)
        report = fc.summarise(runs, "abcde", {**CONFIG, "query_budgets": [4, 5], "primary_queries": 4}, {})
        four = report["by_queries"]["4"]
        self.assertAlmostEqual(four["attacker_success_percent"], 90)
        self.assertAlmostEqual(four["displacement_room_one_try"]["points"], 0)
        self.assertAlmostEqual(four["worst_loss_if_resuming"]["points"], 0)
        self.assertGreaterEqual(four["worst_loss"]["feature"]["draw_aware"]["points"], 20)
        self.assertGreater(four["share_of_page_draws_beyond_displacement_room"], 0)
        base, forced = fc.queries(runs.base, runs.flips), fc.queries(runs.single, runs.flips)[..., 2]
        self.assertAlmostEqual(100 * (ta.flipped_by(base, 4).mean() - ta.flipped_by(forced, 4).mean()), 20)

    def test_fixed_order_never_loses_more_than_displacement_room(self):
        for seed in range(15):
            pages = random_pages(seed)
            owner = np.array([0, 0, 1, 1, 1, 2, 3])
            self.assertTrue(fc.fixed_order_check(pages, owner, 4, [2, 3, 5, 10])["passed"])
            runs = runs_for(ta.FixedOrder(), pages, owner, 4)
            # For a fixed order, resuming and continuing are the same attacker.
            forced = fc.queries(runs.single, runs.flips)
            same = (forced == fc.resumed_queries(runs)) | ~pages.available[None]
            self.assertTrue(same.all())

    def test_fixed_order_check_rejects_an_adaptive_attacker(self):
        patterns = [[letter in flipped for letter in "abcde"] for flipped in
                    ("cde", "", "d", "ae", "abe", "bd", "e", "e", "ad", "ad")]
        pages = pages_from(patterns, 20)
        policy = ta.VerdictTable(pages, ta.no_explanation(len(pages.facts)))
        with mock.patch.object(ta, "FixedOrder", lambda: policy), self.assertRaises(fc.FirstCueError):
            fc.fixed_order_check(pages, np.arange(5), 5, [4])

    def test_enumeration_matches_direct_attacks_and_bounds_every_cue_rule(self):
        owner = np.array([0, 0, 1, 1, 1, 2, 3])
        learn, test = random_pages(100), random_pages(101)
        nothing = ta.no_explanation(len(test.facts))
        for learner in (ta.VerdictTable, fc.OrderedLogistic):
            policy = learner(learn, ta.no_explanation(len(learn.facts)))
            runs = runs_for(policy, test, owner, 4)
            base = fc.queries(runs.base, runs.flips)
            cues = [tuple(np.unique(owner[row])[:1]) for row in test.available]
            first = step20.cue_first(cues, [(j, 0.0) for j in owner])
            direct = ta.queries_to_flip(test, ta.run_attack(policy, test, nothing, 20, first))
            single = fc.queries(runs.single, runs.flips)[0]
            mine = np.array([single[i, runs.chosen[0, i, cue[0]]] if cue else base[0, i]
                             for i, cue in enumerate(cues)])
            np.testing.assert_array_equal(mine, direct)
            report = fc.summarise(runs, "wxyz", CONFIG, {"rule": direct[None]})
            for budget, row in report["by_queries"].items():
                kinds = row["worst_loss"]
                self.assertGreaterEqual(kinds["feature"]["draw_aware_or_no_cue"]["points"] + 1e-9,
                                        row["observed"]["rule"]["loss"]["points"])
                self.assertGreaterEqual(kinds["candidate"]["draw_aware"]["points"] + 1e-9,
                                        kinds["feature"]["draw_aware"]["points"])

    def test_order_keyed_rule_ignores_other_pages(self):
        learn, test = random_pages(100, 60), random_pages(101)
        rule = fc.OrderedLogistic(learn, ta.no_explanation(60), support=45)
        together = ta.run_attack(rule, test, ta.no_explanation(80), 20)
        for i in range(0, 80, 9):
            fresh = fc.OrderedLogistic(learn, ta.no_explanation(60), support=45)
            self.assertEqual(ta.run_attack(fresh, test.take([i]), ta.no_explanation(1), 20)[0], together[i])

    def test_whole_feature_goes_first_and_then_the_learned_rule(self):
        owner = np.array([0, 0, 1, 1, 1, 2, 3])
        pages = random_pages(7)
        policy = ta.VerdictTable(pages, ta.no_explanation(len(pages.facts)))
        runs = runs_for(policy, pages, owner, 4)
        for i, row in enumerate(pages.available):
            members = set(np.flatnonzero(row & (owner == 1)))
            order = [k for k in runs.block[0, i, 1] if k >= 0]
            self.assertLessEqual(set(order[:len(members)]), members or set(order))

    def test_draw_blind_is_never_above_draw_aware(self):
        rng = np.random.default_rng(1)
        loss = rng.integers(-1, 2, (6, 50, 4)).astype(float)
        possible = rng.random((50, 4)) < 0.7
        values = fc.worst_losses(loss, possible)
        self.assertTrue(np.all(values["draw_blind"] <= values["draw_aware"] + 1e-12))
        self.assertTrue(np.all(values["draw_blind_split_draws"] <= values["draw_aware"] + 1e-12))
        self.assertTrue(np.all(values["draw_aware"][~possible.any(axis=1)] == 0))

    def test_answer_rule(self):
        self.assertEqual([fc.answer(x, 5) for x in ([5, 9], [0, 4.99], [0, 5], [4, 6])],
                         ["yes", "no", "unclear", "unclear"])

    def test_changed_config_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.json"
            path.write_text((ROOT / "configs/first_cue_loss_v1.json").read_text().replace("5.0", "6.0"))
            with self.assertRaises(fc.FirstCueError):
                fc.load_config(path)


class SourceTests(unittest.TestCase):
    features = ["no_of_slashes_inpath", "num_query_params", "no_of_images", "has_missing_title"]

    def make_pages(self):
        rng = np.random.default_rng(5)
        ids = ("path_0", "path_1", "query_0", "query_1", "image_1", "title_0")
        rate = dict(zip(ids, (0.3, 0.1, 0.5, 0.2, 0.05, 0.4)))

        def outcome():
            return {edit: bool(rng.random() > rate[edit]) for edit in ids}
        profiles = [{"context": (0, 0, 0), "outcomes": outcome()} for _ in range(120)]
        prior = fit_binary_prior(profiles, (0, 0, 0))
        owner = {"path": 0, "query": 1, "image": 2, "title": 3}
        pages = []
        for i in range(60):
            kept = ids if i % 3 else ids[:-1]
            verdicts = outcome()
            pages.append(fc.SourcePage(f"g{i // 2}", kept, {e: self.features[owner[e.split("_")[0]]] for e in kept},
                                       {e: verdicts[e] for e in kept}, prior,
                                       {"M": self.features[i % 3] if i % 5 else None}))
        pages.append(fc.SourcePage("empty", (), {}, {}, prior, {"M": None}))
        return pages

    def test_source_runs_equal_the_published_search_and_verify(self):
        pages = self.make_pages()
        runs, observed = fc.source_runs(pages, self.features, 20)
        base = fc.queries(runs.base, runs.flips)[0]
        for i, page in enumerate(pages):
            scores = page.prior(page.ids, ()) if page.ids else {}
            best = {feature: min((e for e in page.ids if page.target[e] == feature),
                                 key=lambda e: (-scores[e], page.ids.index(e)))
                    for feature in set(page.target.values())}
            for budget in CONFIG["query_budgets"]:
                for cue, mine in ((None, base[i]), (page.cues["M"], observed["M"][0, i])):
                    trace = run_binary_search(make_plan("x", page.ids, cue, best), True, budget,
                                              page.still_positive.__getitem__, page.prior)
                    self.assertEqual(trace.success, bool(ta.flipped_by(mine, budget)))
        summary = fc.summarise(runs, self.features, CONFIG, observed)
        self.assertEqual(summary["pages_without_any_cue"], 1)
        saved = {"available": runs.available, "flips": runs.flips, "slot_feature": runs.slot_feature,
                 "base": runs.base, "single": runs.single, "block": runs.block}
        self.assertTrue(verify_first_cues(saved, summary)["passed"])
        wrong = copy.deepcopy(summary)
        wrong["by_queries"]["5"]["worst_loss"]["feature"]["draw_blind"]["points"] += 0.01
        with self.assertRaises(FirstCueVerificationError):
            verify_first_cues(saved, wrong)
        broken = {**saved, "base": runs.base.copy()}
        broken["base"][0, 0, 1] = broken["base"][0, 0, 0]
        with self.assertRaises(FirstCueVerificationError):
            verify_first_cues(broken, summary)

    def test_published_counts_are_required(self):
        runs, observed = fc.source_runs(self.make_pages(), self.features, 20)
        base = fc.queries(runs.base, runs.flips)
        counts = {str(b): {"successes": int(ta.flipped_by(base, b).sum())} for b in CONFIG["query_budgets"]}
        fc.check_source("x", runs, observed, {"T": counts}, CONFIG["query_budgets"])
        counts["5"]["successes"] += 1
        with self.assertRaises(fc.FirstCueError):
            fc.check_source("x", runs, observed, {"T": counts}, CONFIG["query_budgets"])


class AdapterTests(unittest.TestCase):
    def test_phish360_pages_use_the_detector_threshold_and_policy_b(self):
        names = ["num_query_params", "no_of_images", "url_length"]

        class Model:
            def predict_proba(self, X):
                return np.column_stack([1 - np.asarray(X)[:, 0], np.asarray(X)[:, 0]])
        candidates = [{"id": "path_0", "target": "no_of_slashes_inpath", "numeric": [0.9, 0, 0], "url": "u"},
                      {"id": "query_0", "target": "num_query_params", "numeric": [0.1, 0, 0], "url": "u"}]
        profiles = [{"context": (0, 0, 0), "outcomes": {"path_0": True, "query_0": i % 2 == 0}} for i in range(40)]
        rows = [{"index": index, "row": {"group_id": f"g{index}", "numeric_features": [0, 0, 1]},
                 "candidates": edits, "cues": {"M": "num_query_params" if edits else None},
                 "target_to_edit": {"no_of_slashes_inpath": "path_0", "num_query_params": "query_0"} if edits else {}}
                for index, edits in ((3, candidates), (8, []))]
        state = {"models": {"logistic_regression": {"model": Model(), "threshold": 0.5, "profiles": profiles,
                                                    "rows": rows}},
                 "url_length_median": 5, "feature_names": names}
        bounded = load_bounded(ROOT / "configs/phish360_bounded_cue_development_v1.json")
        pages = fc.phish360_source_pages("logistic_regression", state, bounded)
        self.assertEqual(pages[0].still_positive, {"path_0": True, "query_0": False})
        self.assertEqual(pages[0].cues, {"M": "num_query_params", "B": "no_of_slashes_inpath"})
        self.assertEqual((pages[1].ids, pages[1].cues), ((), {"M": None, "B": None}))
        runs, observed = fc.source_runs(pages, SourceTests.features, 20)
        self.assertEqual(fc.queries(runs.base, runs.flips).tolist(), [[2, 0]])
        self.assertEqual(observed["B"].tolist(), [[3, 0]])
        report = fc.summarise(runs, SourceTests.features, CONFIG, observed)["by_queries"]["2"]
        self.assertAlmostEqual(report["observed"]["B"]["loss"]["points"], 50)

    def test_compphish_pages_reject_mismatched_edit_names(self):
        row = {"group": "g", "candidate_ids": ("path_0", "title_0"), "outcomes": {"path_0": True, "title_0": False},
               "target_to_edit": {"no_of_slashes_inpath": "path_0", "has_missing_title": "title_0"},
               "prior": None, "M_cue_feature": "has_missing_title"}
        page, = fc.compphish_source_pages([row])
        self.assertEqual(page.target, {"path_0": "no_of_slashes_inpath", "title_0": "has_missing_title"})
        with self.assertRaises(fc.FirstCueError):
            fc.compphish_source_pages([{**row, "target_to_edit": {"no_of_images": "path_0"}}])


class VectorEndToEndTests(unittest.TestCase):
    """Step 20 on made-up rows is the published result that Step 25 must reproduce."""

    @classmethod
    def setUpClass(cls):
        step20_test.CueAwareVectorStudyTests.setUpClass()

    @classmethod
    def tearDownClass(cls):
        step20_test.CueAwareVectorStudyTests.tearDownClass()

    def run_vectors(self, published):
        made, earlier = step19.EndToEndTests, step20_test.CueAwareVectorStudyTests
        path = made.root / "published20.json"
        path.write_text(json.dumps(published))
        config = {**CONFIG, "published_inputs": {"step05": str(made.step05), "step20": str(path)}}
        with (mock.patch.object(step20, "CONFIG_SHA256", step19.digest(earlier.config_path)),
              mock.patch.object(step20, "_versions", return_value={}),
              mock.patch.object(vs, "CONFIG_SHA256", step19.digest(made.config_path))):
            return fc.run_vectors(config, earlier.config_path, made.config_path, made.matrix, made.registry,
                                  made.root, 1)

    def test_reproduces_step_20_and_bounds_forced_cue(self):
        published = step20_test.CueAwareVectorStudyTests.summary
        result, private, observed = self.run_vectors(published)
        for name, setting in result["settings"].items():
            arms = published["detectors"][name]["arms"]
            for budget, row in setting["by_queries"].items():
                rule = setting["order_keyed_rule_against_step20"]
                difference = (rule["trained_none"]["success_percent"][budget]
                              - rule["forced_cue"]["success_percent"][budget])
                for arm in rule:
                    self.assertEqual(rule[arm]["published_success_percent"][budget],
                                     arms[arm]["success_percent"][budget])
                self.assertAlmostEqual(row["observed"]["forced_cue"]["loss"]["points"], difference)
                self.assertGreaterEqual(row["worst_loss"]["feature"]["draw_aware_or_no_cue"]["points"] + 1e-9,
                                        difference)
            runs = private[name]
            saved = {"available": runs.available, "flips": runs.flips, "slot_feature": runs.slot_feature,
                     "base": runs.base, "single": runs.single, "block": runs.block,
                     "observed_nameable": observed[name]["nameable"]}
            self.assertEqual(verify_first_cues(saved, setting)["recounted_losses"], 40)
            self.assertTrue(setting["fixed_order_check"]["passed"])
        json.dumps(result)

    def test_stops_when_a_published_rate_differs(self):
        published = copy.deepcopy(step20_test.CueAwareVectorStudyTests.summary)
        published["detectors"]["gradient_boosting"]["arms"]["forced_cue"]["success_percent"]["5"] += 0.01
        with self.assertRaises(fc.FirstCueError):
            self.run_vectors(published)


if __name__ == "__main__":
    unittest.main()
