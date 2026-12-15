"""Representation construction and frozen protocol checks for Step 17."""

import json
import tempfile
import unittest
from pathlib import Path

from compphish_impl.phish360_representation_bridge import (
    RepresentationBridgeError, group_interval, load_config,
    make_counterfactual_inputs)


class BridgeTests(unittest.TestCase):
    def test_counterfactual_inputs_hold_untargeted_values_and_original_url(self):
        rows = [{"row": {"row_id": "phish:1", "url": "https://example.test/a",
                         "numeric_features": [3.0, 2.0, 0.0]},
                 "candidates": [{"id": "path_0", "target": "slashes",
                                  "numeric": [5.0, 3.0, 0.0],
                                  "url": "https://example.test/a/help/"}]}]
        inputs, labels = make_counterfactual_inputs(rows, ["length", "slashes", "images"])
        self.assertEqual(labels, [("phish:1", "path_0")])
        self.assertEqual(inputs["target_only_numeric"][0].tolist(), [[3.0, 3.0, 0.0]])
        self.assertEqual(inputs["reextracted_numeric"][0].tolist(), [[5.0, 3.0, 0.0]])
        self.assertEqual(inputs["target_only_numeric"][1], ["https://example.test/a"])
        self.assertEqual(inputs["reextracted_numeric"][1], ["https://example.test/a"])
        self.assertEqual(inputs["full_source"][1], ["https://example.test/a/help/"])

    def test_config_rejects_held_out_or_policy_change(self):
        original = json.loads(Path("configs/phish360_representation_bridge_v1.json").read_text())
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps(original))
            self.assertEqual(load_config(path)["analysis_split"], "development")
            original["held_out_access_allowed"] = True
            path.write_text(json.dumps(original))
            with self.assertRaises(RepresentationBridgeError):
                load_config(path)
            original["held_out_access_allowed"] = False
            original["prior"] = "refit_on_abstract_outcomes"
            path.write_text(json.dumps(original))
            with self.assertRaises(RepresentationBridgeError):
                load_config(path)

    def test_group_interval_keeps_paired_signed_values(self):
        groups = ["a", "a", "b", "c"]
        values = [1, -1, 1, 1]
        result = group_interval(groups, values, 17, 1000)
        self.assertEqual(result["difference"], 0.5)
        self.assertEqual(result["groups"], 3)
        self.assertEqual(result, group_interval(groups, values, 17, 1000))


if __name__ == "__main__":
    unittest.main()
