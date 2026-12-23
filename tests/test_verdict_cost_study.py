"""Step 22: verdict-counting campaigns, detector hardening and both stages, on made-up rows."""

import copy
import json
import unittest
from dataclasses import replace
from unittest import mock

import joblib
import numpy as np

from compphish_impl import vector_studies as vs
from compphish_impl import verdict_campaign as vc
from compphish_impl import verdict_cost_study as study
from compphish_impl.verdict_cost_verification import (VerdictCostVerificationError, replay_campaign,
                                                      verify_campaigns)
from tests import test_vector_studies as step19

ROOT = study.REPO_ROOT
CONFIG = study.load_config(ROOT / "configs/compphish_verdict_cost_v1.json")


def made_up_pages(seed: int, count: int = 60, size: int = 7) -> vc.CampaignPages:
    rng = np.random.default_rng(seed)
    available = rng.random((count, size)) < .8
    available[0] = False  # a page with nothing to change still costs its first verdict
    return vc.CampaignPages(rng.integers(0, 3, count), available, available & (rng.random((count, size)) < .2),
                            vc.prior_order(rng.random((count, size))), rng.integers(0, 4, count), np.full(count, -1))


class CampaignTests(unittest.TestCase):
    def test_campaigns_equal_the_one_verdict_at_a_time_replay(self):
        for seed in range(4):
            pages = made_up_pages(seed)
            orders = vc.page_orders([str(i // 2) for i in range(60)], 6, np.random.default_rng(seed))
            trace = {"candidates": 7, "context": pages.context.tolist(),
                     "available": [np.flatnonzero(row).tolist() for row in pages.available],
                     "flips": [np.flatnonzero(row).tolist() for row in pages.flips]}
            arm = {"order": pages.order.tolist(), "key": pages.key.tolist()}
            for limit, strength, target in ((2, 1, 3), (5, 4, 8), (20, 1, 999)):
                setting = vc.Setting(limit, strength)
                totals, flipped, log = vc.run_campaigns(pages, orders, setting, target, record=True)
                for c, order in enumerate(orders.tolist()):
                    expected = replay_campaign(trace, arm, order, {"page_limit": limit, "strength": strength}, target)
                    self.assertEqual((totals[c], flipped[c], [list(item) for item in log[c]]), expected)

    def test_every_verdict_is_counted(self):
        flips = np.zeros((3, 2), dtype=bool)
        flips[2, 1] = True
        pages = vc.CampaignPages(np.zeros(3, int), np.ones((3, 2), bool), flips,
                                 np.tile([0, 1], (3, 1)), np.zeros(3, int), np.full(3, -1))
        totals, flipped, _ = vc.run_campaigns(pages, np.array([[0, 1, 2]]), vc.Setting(5, 1000), 1)
        # Three first verdicts, two failures on each of two pages, then a failure and a flip.
        self.assertEqual((totals[0], flipped[0]), (9, 1))
        hinted = study.hinted_view(pages)
        self.assertEqual(hinted.hint.tolist(), [-1, -1, 1])
        self.assertEqual(vc.run_campaigns(hinted, np.array([[2, 0, 1]]), vc.Setting(5, 1), 1)[0][0], 2)

    def test_orders_use_each_group_once_unless_resampled(self):
        groups = [str(i // 3) for i in range(30)]
        orders = vc.page_orders(groups, 5, np.random.default_rng(0))
        self.assertTrue(all(sorted(page // 3 for page in order) == list(range(10)) for order in orders))
        drawn = vc.page_orders(groups, 5, np.random.default_rng(0), resample=True)
        counts = {tuple(np.bincount(order // 3, minlength=10)) for order in drawn}
        self.assertEqual(len(counts), 1)  # one resample is shared by all of its orders

    def test_ignoring_the_explanation_equals_having_none(self):
        pages = made_up_pages(9)
        plain = replace(pages, key=np.zeros(60, int))
        ignored = vc.with_explanation(plain, plain.order[:, ::-1], pages.key, vc.Setting(5, 1))
        np.testing.assert_array_equal(ignored.order, plain.order)
        np.testing.assert_array_equal(ignored.key, plain.key)

    def test_named_features_come_first(self):
        slots = [(0, 1.), (0, 2.), (1, 1.), (2, 1.)]
        view = vc.CampaignPages(np.zeros(2, int), np.ones((2, 4), bool), np.zeros((2, 4), bool),
                                np.tile([3, 2, 1, 0], (2, 1)), np.zeros(2, int), np.full(2, -1))
        order, key = study.cued_parts([(1,), ((2, -1), (0, 1))], view, slots, 3)
        self.assertEqual(order.tolist(), [[3, 2, 0, 1], [2, 1, 3, 0]])
        self.assertEqual(key.tolist(), [4, 5])


class TwoStageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = step19.EndToEndTests
        cls.base.setUpClass()
        cls.config = copy.deepcopy(CONFIG)
        cls.config.update(target_flips=8, descriptive_targets=[4], page_orders=20, random_cue_draws=4)
        cls.config["bootstrap"]["replicates"] = 40
        cls.config["hardening"].update(rounds=2, params={"max_depth": 2, "n_estimators": 40})
        cls.config["explanations"]["lime_samples"] = 200
        with mock.patch.object(vs, "CONFIG_SHA256", step19.digest(cls.base.config_path)):
            cls.grammar = vs.load_config(cls.base.config_path)
        cls.parts = study.load_parts(cls.base.matrix, cls.grammar)
        step05 = json.loads(cls.base.step05.read_text())
        cls.existing = {name: (joblib.load(cls.base.root / f"{name}.joblib"),
                               step05["models"][name]["development"]["threshold"])
                        for name in ("gradient_boosting", "logistic_regression")}
        cls.design, cls.hardened = study.run_design(cls.config, cls.grammar, step19.BOOSTING, cls.parts, cls.existing)
        cls.design = json.loads(json.dumps(cls.design))
        cls.passed = {**cls.design, "design_passed": True}
        cls.models = {"hardened_boosting": cls.hardened, **{k: model for k, (model, _) in cls.existing.items()}}
        cls.summary, cls.traces = cls.evaluate()

    @classmethod
    def tearDownClass(cls):
        cls.base.tearDownClass()

    @classmethod
    def evaluate(cls):
        return json.loads(json.dumps(study.run_evaluation(cls.config, cls.grammar, cls.passed, cls.parts,
                                                          cls.models, 1)))

    def test_design_never_uses_the_final_partition(self):
        broken = {**self.parts, "evaluation": None}
        again, _ = study.run_design(self.config, self.grammar, step19.BOOSTING, broken, self.existing)
        self.assertEqual(json.loads(json.dumps(again)), self.design)

    def test_hardening_runs_every_round_and_adds_rows(self):
        rounds = self.design["hardening_rounds"]
        self.assertEqual([item["round"] for item in rounds], [0, 1, 2])
        self.assertTrue(all(item["added_rows"] > 0 for item in rounds[1:]))

    def test_failed_design_blocks_evaluation(self):
        with self.assertRaises(study.VerdictCostError):
            study.run_evaluation(self.config, self.grammar, {**self.design, "design_passed": False}, self.parts,
                                 self.models, 1)

    def test_verifier_accepts_the_run_and_rejects_changes(self):
        result = verify_campaigns(self.config, self.summary, self.traces)
        self.assertEqual(result["recounted_savings"], len(self.traces))
        self.assertGreater(len(self.traces), 0)
        name = self.traces[0]["model"]
        for change in ("submission", "saving", "label"):
            summary, traces = copy.deepcopy((self.summary, self.traces))
            if change == "submission":
                traces[0]["arms"]["one_cue"]["submissions"][0].pop()
            elif change == "saving":
                summary["detectors"][name]["one_cue_saving"]["saving_percent"] += 1
            else:
                summary["detectors"][name]["one_cue_saving"]["label"] = "other"
            with self.assertRaises(VerdictCostVerificationError):
                verify_campaigns(self.config, summary, traces)

    def test_rerun_is_identical_and_has_no_row_identifiers(self):
        self.assertEqual(self.evaluate()[0], self.summary)
        self.assertNotIn("serial", json.dumps(self.summary))


if __name__ == "__main__":
    unittest.main()
