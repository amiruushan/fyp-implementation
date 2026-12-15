"""Frozen Phish360 attack protocol and paired uncertainty checks."""

import json
import tempfile
import unittest
from pathlib import Path

from compphish_impl.phish360_dev_attacks import (_draw_feature, _load_config,
                                                _paired_interval, Phish360AttackError)


class Phish360DevAttackTests(unittest.TestCase):
    def test_protocol_rejects_held_out_access_and_changed_grammar(self):
        config = json.loads(Path("configs/phish360_dev_attacks_v1.json").read_text())
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps(config))
            self.assertEqual(_load_config(path)["primary_budget_including_initial"], 5)
            config["held_out_attack_access_allowed"] = True
            path.write_text(json.dumps(config))
            with self.assertRaises(Phish360AttackError):
                _load_config(path)
            config["held_out_attack_access_allowed"] = False
            config["candidate_grammar"]["query"].append("extra=1")
            path.write_text(json.dumps(config))
            with self.assertRaises(Phish360AttackError):
                _load_config(path)

    def test_paired_group_interval_preserves_all_start_difference(self):
        groups = ["a", "a", "b", "c"]
        V = [True, False, False, True]
        M = [True, True, False, False]
        result = _paired_interval(groups, V, M, 9, 1000)
        self.assertEqual(result["difference"], 0.0)
        self.assertEqual(result["groups"], 3)
        self.assertEqual(result, _paired_interval(groups, V, M, 9, 1000))

    def test_random_cue_is_reproducible_and_uses_only_feasible_features(self):
        config = _load_config(Path("configs/phish360_dev_attacks_v1.json"))
        features = ("num_query_params", "no_of_images", "has_missing_title")
        choices = [_draw_feature(config, "url_char_numeric", "phish:7", seed, features)
                   for seed in range(100)]
        self.assertTrue(set(choices) <= set(features))
        self.assertGreater(len(set(choices)), 1)
        self.assertEqual(choices, [_draw_feature(config, "url_char_numeric", "phish:7", seed, features)
                                   for seed in range(100)])
        self.assertIsNone(_draw_feature(config, "url_char_numeric", "phish:7", 0, ()))


if __name__ == "__main__":
    unittest.main()
