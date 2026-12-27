"""Made-up-data checks of the Step 26 detector rotation study."""

import copy
import json
import unittest
from pathlib import Path
from unittest import mock

import numpy as np

from compphish_impl import cue_aware_vector_study as step20
from compphish_impl import detector_rotation_study as rot
from compphish_impl import trained_attacker as ta
from compphish_impl import vector_studies as vs
from tests import test_vector_studies as step19

ROOT = rot.REPO_ROOT
CONFIG = rot.load_config(ROOT / "configs/detector_rotation_v1.json")


def made_served(flips, page, active, cue):
    flips = np.array(flips, bool)
    pages = ta.Pages(np.zeros((len(flips), 1)), np.zeros(len(flips), int), np.ones_like(flips), flips,
                     tuple(f"g{i}" for i in page))
    return rot.Served(pages, np.array(page), np.array(active), cue, [(0,)] * len(flips), np.ones(len(flips), bool))


class InformedAttackerTests(unittest.TestCase):
    def test_cue_that_names_the_detector_is_worth_the_whole_gap(self):
        served = made_served([[1, 0], [0, 1]] * 3, [0, 0, 1, 1, 2, 2], [0, 1] * 3, [(0,), (1,)] * 3)
        result = rot.informed_attacker(served, served.cue)
        self.assertAlmostEqual(result["success_without_cue"], 50)
        self.assertAlmostEqual(result["gain_points"], 50)
        self.assertAlmostEqual(result["total_variation_bound_points"], 50)
        self.assertAlmostEqual(result["information_nats"], np.log(2))

    def test_cue_from_the_whole_pool_is_worth_nothing(self):
        served = made_served([[1, 0], [0, 1]], [0, 0], [0, 1], [(0,), (1,)])
        result = rot.informed_attacker(served, served.pool_cue)
        self.assertEqual((result["gain_points"], result["information_nats"]), (0, 0))

    def test_bound_holds_for_random_pools(self):
        rng = np.random.default_rng(4)
        for _ in range(50):
            served = made_served(rng.random((40, 5)) < 0.3, np.repeat(np.arange(10), 4), np.tile(np.arange(4), 10),
                                 [(int(c),) for c in rng.integers(0, 3, 40)])
            result = rot.informed_attacker(served, served.cue)
            self.assertLessEqual(result["gain_points"], result["information_bound_points"] + 1e-9)


class RuleTests(unittest.TestCase):
    def test_verdicts(self):
        def labels(benefit, cue, placebo):
            return {"rotation_benefit": {"label": benefit}, "cue_gain_under_rotation": {"label": cue},
                    "cue_minus_random_cue_under_rotation": {"label": placebo}}
        self.assertEqual(rot.verdict(labels(*["positive"] * 3)), "explanations_undo_rotation")
        self.assertEqual(rot.verdict(labels("unclear", "positive", "positive")), "rotation_did_not_protect")
        self.assertEqual(rot.verdict(labels("positive", "no_material_effect", "unclear")),
                         "explanations_do_not_undo_rotation")
        self.assertEqual(rot.verdict(labels("positive", "positive", "unclear")), "unclear")

    def test_success_counts_only_allowed_tries(self):
        orders = np.array([[[0, 1, -1]], [[1, -1, -1]]], dtype=np.int8)
        flips = np.array([[False, True]])
        self.assertEqual([rot.success(orders, flips, q)[0] for q in (2, 3)], [0.5, 1.0])


class EndToEndTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        made = step19.EndToEndTests
        made.setUpClass()
        cls.config = copy.deepcopy(CONFIG)
        cls.config.update(learning_pages=30, learning_draws=2, minimum_groups=20)
        cls.config["pool"].update(pools=2, detectors=3, minimum_development_recall=0.1)
        cls.config["false_positive_target"] = 0.1
        cls.config["bootstrap"]["replicates"] = 200
        step05 = json.loads(made.step05.read_text())
        for name, params in (("logistic_regression", {"C": 10.0}),
                             ("gradient_boosting", {"max_depth": 2, "n_estimators": 100})):
            step05["models"][name]["selected_params"] = params
        cls.step05 = made.root / "step05-rotation.json"
        cls.step05.write_text(json.dumps(step05))
        with (mock.patch.object(step20, "_versions", return_value={}),
              mock.patch.object(vs, "CONFIG_SHA256", step19.digest(made.config_path))):
            cls.result, cls.private = rot.run_study(
                cls.config, made.config_path, ROOT / "configs/detector_training_v1.json", made.matrix,
                made.registry, cls.step05, 1)

    @classmethod
    def tearDownClass(cls):
        step19.EndToEndTests.tearDownClass()

    def test_result_is_complete_and_recounted(self):
        json.dumps(self.result)
        for detector in self.result["detectors"].values():
            for kind in detector.values():
                self.assertTrue(kind["verification"]["passed"])
                self.assertEqual(kind["pairs"] * 2 * 7, kind["verification"]["replayed_orders"])
                for row in kind["informed_attacker"]["pool_cue"]:
                    self.assertAlmostEqual(row["gain_points"], 0)
                    self.assertAlmostEqual(row["information_nats"], 0)

    def test_pool_cue_is_the_same_for_every_active_detector(self):
        for pools in self.private.values():
            for served, _ in pools:
                for page in np.unique(served.page):
                    self.assertEqual(len({served.pool_cue[i] for i in np.flatnonzero(served.page == page)}), 1)

    def test_single_and_pool_arms_use_the_same_pairs(self):
        for pools in self.private.values():
            for _, orders in pools:
                self.assertEqual({values.shape for values in orders.values()}, {orders["pool_none"].shape})
                self.assertTrue(np.all(orders["single_none"][..., 0] >= 0))

    def test_changed_order_is_rejected(self):
        summary = self.result["detectors"]["gradient_boosting"]["different_features"]
        pools = [(served, {arm: values.copy() for arm, values in orders.items()})
                 for served, orders in self.private["gradient_boosting_different_features"]]
        served, orders = pools[0]
        row = np.flatnonzero(served.pages.flips[np.arange(len(served.page)), orders["pool_none"][0, :, 0]])[0]
        orders["pool_none"][0, row, 1] = (orders["pool_none"][0, row, 0] + 1) % served.pages.flips.shape[1]
        with self.assertRaises(ValueError):
            rot.verify(summary, pools)


if __name__ == "__main__":
    unittest.main()
