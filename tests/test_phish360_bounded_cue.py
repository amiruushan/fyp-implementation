"""Policy, abstention, provenance and matched-search regression tests."""

import json
import tempfile
import unittest
from pathlib import Path

from compphish_impl.attacker_interface import fixed_prior, make_plan, run_binary_search
from compphish_impl.phish360_bounded_cue import (
    BoundedCueError, choose_cue, load_config, wilson_upper,
)
from audit.verify_bounded_cue import verify


class BoundedCueTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.config = load_config(Path("configs/phish360_bounded_cue_development_v1.json"))

    def test_train_binary_risk_selects_low_bound_factual_feature(self):
        profiles = [{"context": (0, 0, 0),
                     "outcomes": {"path_0": True, "query_0": i >= 15}}
                    for i in range(30)]
        decision = choose_cue(("no_of_slashes_inpath", "num_query_params"),
                              {"no_of_slashes_inpath": "path_0",
                               "num_query_params": "query_0"},
                              profiles, (0, 0, 0), self.config)
        self.assertEqual(decision["feature"], "no_of_slashes_inpath")
        self.assertEqual(decision["support"], 30)
        self.assertEqual(decision["training_flips"], 0)
        self.assertLess(decision["risk_upper"], 0.2)

    def test_insufficient_support_and_high_risk_abstain(self):
        mapping = {"num_query_params": "query_0"}
        rare = [{"context": (0, 0, 0), "outcomes": {"query_0": True}}] * 19
        result = choose_cue(("num_query_params",), mapping, rare, (0, 0, 0), self.config)
        self.assertIsNone(result["feature"])
        self.assertEqual(result["reason"], "insufficient_support")
        risky = [{"context": (0, 0, 0), "outcomes": {"query_0": False}}] * 30
        result = choose_cue(("num_query_params",), mapping, risky, (0, 0, 0), self.config)
        self.assertIsNone(result["feature"])
        self.assertEqual(result["reason"], "risk_bound")
        self.assertGreater(wilson_upper(30, 30, 1.645), 0.2)

    def test_context_fallback_uses_training_profiles_only(self):
        profiles = ([{"context": (1, 1, 1), "outcomes": {"path_0": True}}] * 3
                    + [{"context": (0, 0, 0), "outcomes": {"path_0": True}}] * 27)
        result = choose_cue(("no_of_slashes_inpath",),
                            {"no_of_slashes_inpath": "path_0"}, profiles,
                            (1, 1, 1), self.config)
        self.assertEqual(result["support"], 30)

    def test_abstention_follows_V_with_same_candidates_and_initial_query(self):
        ids = ("path_0", "query_0", "image_1")
        edits = {"no_of_slashes_inpath": "path_0"}
        V = make_plan("V", ids, None, edits)
        B = make_plan("B", ids, None, edits)
        M = make_plan("M", ids, "no_of_slashes_inpath", edits)
        self.assertEqual(V.candidates, B.candidates)
        self.assertEqual(V.candidates, M.candidates)
        oracle = lambda edit: edit != "query_0"
        prior = fixed_prior({"path_0": .1, "query_0": .9, "image_1": .2})
        for budget in (2, 3, 5):
            v = run_binary_search(V, True, budget, oracle, prior)
            b = run_binary_search(B, True, budget, oracle, prior)
            self.assertEqual((v.history, v.success, v.queries),
                             (b.history, b.success, b.queries))
            self.assertEqual(b.queries, 1 + len(b.history))

    def test_config_refuses_held_out_or_changed_input_hash(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            for field, value in (("held_out_access_allowed", True),
                                 ("step15_private_trace_sha256", "0" * 64)):
                changed = dict(self.config)
                changed[field] = value
                path.write_text(json.dumps(changed), encoding="utf-8")
                with self.assertRaises(BoundedCueError):
                    load_config(path)

    def test_independent_checker_rejects_unpinned_result(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "aggregate.json"
            path.write_text(json.dumps({
                "held_out_rows_scored": 0,
                "held_out_attack_outcomes_opened": False,
                "input_sha256": {"config": "0" * 64},
            }), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Provenance hash differs"):
                verify(Path("configs/phish360_bounded_cue_development_v1.json"),
                       path, Path(directory) / "missing_B_traces",
                       Path(directory) / "missing_step15_traces",
                       Path(directory) / "missing_membership")


if __name__ == "__main__":
    unittest.main()
