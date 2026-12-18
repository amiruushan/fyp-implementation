"""Small tests for the saved-observation audit's group resampling."""

import unittest

import numpy as np

from audit.verify_saved_phish360 import original_group_interval


class SavedAuditTests(unittest.TestCase):
    def test_unequal_group_sizes_keep_row_multiplicity(self):
        groups = {"first": [1, 1], "second": [2, -1]}
        got = original_group_interval(groups, 19, 1000)
        rng = np.random.default_rng(19)
        # Enumerate each selected group's paired rows, including repeated groups.
        observations = {"first": [1], "second": [0, -1]}
        draws = []
        for _ in range(1000):
            chosen = rng.integers(0, 2, size=2)
            values = [v for index in chosen
                      for v in observations[("first", "second")[index]]]
            draws.append(sum(values) / len(values))
        expected = np.quantile(draws, [.025, .975]).tolist()
        self.assertEqual(got["group_bootstrap_95"], expected)
        self.assertEqual(got["groups"], 2)

    def test_single_group_interval_is_constant(self):
        got = original_group_interval({"only": [3, -1]}, 23, 100)
        self.assertEqual(got["group_bootstrap_95"], [-1 / 3, -1 / 3])


if __name__ == "__main__":
    unittest.main()
