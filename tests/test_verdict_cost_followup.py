"""Step 23: equal rules for every attacker, on made-up rows."""

import copy
import json
import unittest

import numpy as np

from compphish_impl import verdict_cost_followup as followup
from compphish_impl.verdict_cost_verification import VerdictCostVerificationError, verify_followup
from tests import test_verdict_cost_study as step22

CONFIG = followup.load_config(followup.REPO_ROOT / "configs/compphish_verdict_cost_v2.json")


class FollowupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = step22.TwoStageTests
        cls.base.setUpClass()
        cls.config = copy.deepcopy(CONFIG)
        cls.config.update(pages_per_campaign=30, page_orders=20, random_cue_draws=4, placebo_limit_percent=100.0)
        cls.config["bootstrap"]["replicates"] = 40
        cls.config["explanations"]["lime_samples"] = 200
        cls.summary, cls.trace = cls.run_followup(cls.config)

    @classmethod
    def tearDownClass(cls):
        cls.base.tearDownClass()

    @classmethod
    def run_followup(cls, config):
        return json.loads(json.dumps(followup.run_followup(
            config, cls.base.grammar, cls.base.design, cls.base.parts, cls.base.models, 1)))

    def test_every_attacker_has_the_same_limit_weight_and_pages(self):
        for detector in self.summary["detectors"].values():
            uses = [arm["use"] for arm in detector["arms"].values()]
            self.assertEqual({(use["page_limit"], use["strength"]) for use in uses},
                             {(5, detector["learning_strength"])})
        self.assertEqual({len(order) for order in self.trace["page_orders"]}, {30})

    def test_verifier_accepts_the_run_and_rejects_changes(self):
        result = verify_followup(self.config, self.summary, self.trace)
        self.assertEqual(result, {"replayed_campaigns": 100, "recounted_savings": 4})
        main = self.config["main_detector"]
        for change in ("verdicts", "limit", "label"):
            summary, trace = copy.deepcopy((self.summary, self.trace))
            if change == "verdicts":
                trace["arms"]["random_cue"]["verdicts"][3] += 1
            elif change == "limit":
                summary["detectors"][main]["arms"]["none"]["use"]["page_limit"] = 10
            else:
                summary["detectors"][main]["contrasts"]["one_cue_against_random_cue"]["label"] = "other"
            with self.assertRaises(VerdictCostVerificationError):
                verify_followup(self.config, summary, trace)

    def test_failed_placebo_stops_before_the_final_pages(self):
        summary, trace = self.run_followup({**self.config, "placebo_limit_percent": -1.0})
        self.assertFalse(summary["placebo_passed"])
        self.assertEqual((trace, list(summary["detectors"])), ({}, [self.config["main_detector"]]))
        self.assertNotIn("arms", summary["detectors"][self.config["main_detector"]])

    def test_random_features_are_distinct_and_available(self):
        slots = [(0, 1.), (0, 2.), (1, 1.), (2, 1.), (3, 1.)]
        available = np.array([[1, 1, 1, 1, 0], [0, 1, 0, 0, 0]], dtype=bool)
        for seed in range(10):
            first, second = followup.random_features(available, slots, 3, [seed])
            self.assertEqual((sorted(first), second), ([0, 1, 2], (0,)))

    def test_rerun_is_identical_and_has_no_row_identifiers(self):
        self.assertEqual(self.run_followup(self.config)[0], self.summary)
        self.assertNotIn("serial", json.dumps(self.summary))


if __name__ == "__main__":
    unittest.main()
