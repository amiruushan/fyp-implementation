"""Integrity tests for the read-only historical vector verifier."""

import unittest

from audit.verify_original_vector_saved import binary, grouped_interval


class OriginalVectorSavedTests(unittest.TestCase):
    def test_group_bootstrap_retains_row_multiplicity(self):
        # If four-row group A is drawn three times and a singleton once,
        # its paired difference is 12/13, not a group-unweighted 3/4.
        groups = {"A": [1, 1, 1, 1], "B": [0], "C": [0], "D": [0]}
        lower, upper = grouped_interval(groups, seed=17, replicates=10000)
        self.assertGreaterEqual(lower, 0)
        self.assertGreater(upper, 0.9)
        self.assertLess(upper, 1)

    def test_group_interval_is_deterministic_for_original_seed(self):
        groups = {"z": [1, -1], "a": [1, 1], "m": [0]}
        self.assertEqual(grouped_interval(groups, 20261123, 100),
                         grouped_interval(dict(reversed(list(groups.items()))),
                                          20261123, 100))

    def test_rejects_nonbinary_saved_outcome(self):
        self.assertEqual(binary("0", "saved"), 0)
        self.assertEqual(binary("1", "saved"), 1)
        for value in ("", "2", "true", "-1"):
            with self.assertRaises(ValueError):
                binary(value, "saved")


if __name__ == "__main__":
    unittest.main()
