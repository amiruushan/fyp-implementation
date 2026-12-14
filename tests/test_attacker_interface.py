"""Meaningful invariants for the Step 6 binary-only attacker boundary."""

import unittest

from compphish_impl.attacker_interface import make_plan, run_binary_search


TARGETS = {"path": "edit_path", "query": "edit_query", "image": "edit_image"}
CANDIDATES = ("edit_path", "edit_query", "edit_image")


class AttackerInterfaceTests(unittest.TestCase):
    def test_cue_changes_priority_but_not_candidate_grammar_or_budget(self):
        baseline = make_plan("V", CANDIDATES, None, TARGETS)
        disclosed = make_plan("M", CANDIDATES, "image", TARGETS)
        seen = []

        def oracle(edit):
            seen.append(edit)
            return edit != "edit_query"

        def prior(remaining, history):
            return {name: {"edit_path": 0.8, "edit_query": 0.6, "edit_image": 0.2}[name]
                    for name in remaining}

        v = run_binary_search(baseline, True, 3, oracle, prior)
        m = run_binary_search(disclosed, True, 3, oracle, prior)
        self.assertEqual(baseline.candidates, disclosed.candidates)
        self.assertEqual(v.history, (("edit_path", True), ("edit_query", False)))
        self.assertEqual(m.history, (("edit_image", True), ("edit_path", True)))
        self.assertEqual(v.queries, 3)
        self.assertEqual(m.queries, 3)
        self.assertTrue(v.success)
        self.assertFalse(m.success)

    def test_binary_feedback_can_change_remaining_priority(self):
        plan = make_plan("V", CANDIDATES, None, TARGETS)
        calls = []

        def prior(remaining, history):
            calls.append(history)
            if history:
                return {name: (1.0 if name == "edit_image" else 0.0) for name in remaining}
            return {name: (1.0 if name == "edit_path" else 0.0) for name in remaining}

        trace = run_binary_search(plan, True, 4, lambda edit: edit != "edit_image", prior)
        self.assertEqual(trace.history, (("edit_path", True), ("edit_image", False)))
        self.assertEqual(calls[1], (("edit_path", True),))
        self.assertEqual(trace.queries, 3)

    def test_oracle_cannot_return_continuous_score(self):
        plan = make_plan("V", CANDIDATES, None, TARGETS)
        with self.assertRaises(TypeError):
            run_binary_search(plan, True, 2, lambda _: 0.72,
                              lambda remaining, _: {name: 1.0 for name in remaining})


if __name__ == "__main__":
    unittest.main()
