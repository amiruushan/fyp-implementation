"""End-to-end check of Step 20 on made-up rows."""

import copy
import json
import unittest
from unittest import mock

import numpy as np

from compphish_impl import cue_aware_vector_study as study
from compphish_impl import vector_studies as vs
from compphish_impl.cue_aware_verification import CueAwareVerificationError, verify_vector_run
from tests import test_vector_studies as step19

ROOT = study.REPO_ROOT


class CueAwareVectorStudyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        step19.EndToEndTests.setUpClass()
        cls.config = study.load_config(ROOT / "configs/compphish_cue_aware_vector_v1.json")
        cls.config.update(learning_pages=60, learning_draws=2, random_cue_draws=4, training_curve=[25, 60])
        cls.config["bootstrap"]["replicates"] = 200
        cls.config["explanations"]["lime_samples"] = 300
        cls.config_path = step19.EndToEndTests.root / "step20.json"
        cls.config_path.write_text(json.dumps(cls.config))
        cls.summary, cls.pages, cls.orders = json.loads(json.dumps(cls.run_study()))

    @classmethod
    def tearDownClass(cls):
        step19.EndToEndTests.tearDownClass()

    @classmethod
    def run_study(cls):
        with (mock.patch.object(study, "CONFIG_SHA256", step19.digest(cls.config_path)),
              mock.patch.object(study, "_versions", return_value={}),
              mock.patch.object(vs, "CONFIG_SHA256", step19.digest(step19.EndToEndTests.config_path))):
            return study.run_study(cls.config_path, step19.EndToEndTests.config_path, step19.EndToEndTests.matrix,
                                   step19.EndToEndTests.registry, step19.EndToEndTests.step05, step19.EndToEndTests.root, 1)

    def test_untrained_arms_equal_step_19(self):
        earlier = step19.EndToEndTests.aggregate["studies"]["first_available"]["models"]
        for name, detector in self.summary["detectors"].items():
            reported = earlier[name]["all_start_arms"]
            for mine, theirs in (("untrained_none", "V"), ("untrained_cue", "M_global")):
                self.assertAlmostEqual(detector["arms"][mine]["success_percent"]["5"],
                                       reported[theirs]["1x5"]["rate_percent"])

    def test_verifier_recounts_and_rejects_changes(self):
        result = verify_vector_run(self.config, self.summary, self.pages, self.orders)
        self.assertEqual(result["recounted_contrasts"], 14)
        for change in ("order", "flip", "label"):
            summary, pages, orders = copy.deepcopy((self.summary, self.pages, self.orders))
            if change == "order":
                next(row for row in orders if row["arm"] == "trained_none")["tried"][0].insert(0, 999)
            elif change == "flip":
                page = next(page for page in pages if page["flips"])
                page["flips"] = []
            else:
                summary["detectors"]["gradient_boosting"]["A"]["trained_cue_gain"]["label"] = "none"
            with self.assertRaises(CueAwareVerificationError):
                verify_vector_run(self.config, summary, pages, orders)

    def test_rerun_is_identical(self):
        summary, _, orders = json.loads(json.dumps(self.run_study()))
        self.assertEqual(summary, self.summary)
        self.assertEqual(orders, self.orders)

    def test_all_arms_agree_after_every_candidate(self):
        for detector in self.summary["detectors"].values():
            final = {round(arm["success_percent"]["20"], 6) for name, arm in detector["arms"].items()}
            self.assertLessEqual(max(final) - min(final), 6)  # up to 20 candidates, 19 allowed

    def test_figa_moves_top_features_in_the_benign_direction(self):
        X = np.array([[1.0, 5.0], [2.0, 9.0]])
        moved = study.figa_vectors(X, np.zeros(2), np.full(2, 10.0), np.array([False, True]),
                                   np.array([1, 0]), np.array([1.0, -1.0]), 1, 0.5)
        np.testing.assert_allclose(moved, [[1.0, 2.0], [2.0, 4.0]])  # 5-3=2; 9-5.5=3.5 rounds back to 4
        priority = study.figa_priority(X, [(0, 0.0), (0, 10.0), (1, 0.0), (1, 10.0)],
                                       np.array([1, 0]), np.array([1.0, -1.0]))
        self.assertEqual(np.argsort(-priority[0], kind="stable").tolist(), [2, 1, 3, 0])

    def test_training_equivalence(self):
        curve = {0: 0.2, 50: 0.4, 100: 0.8}
        self.assertEqual(study.pages_of_training(curve, 0.6), {"pages": 75.0, "reached": True})
        self.assertEqual(study.pages_of_training(curve, 0.9), {"pages": None, "reached": False})

    def test_public_summary_has_no_row_identifiers(self):
        text = json.dumps(self.summary)
        self.assertNotIn('"serial"', text)
        self.assertNotIn('"g1"', text)


if __name__ == "__main__":
    unittest.main()
