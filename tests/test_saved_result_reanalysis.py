import unittest

import numpy as np

from compphish_impl import saved_result_reanalysis as sr


class ReanalysisTests(unittest.TestCase):
    def test_group_means_match_the_direct_calculation(self):
        groups = sr.Groups(["a", "a", "b", "c"], replicates=50, seed=1)
        result = groups.mean([1, 0, 1, 0], 0.95)
        self.assertEqual((groups.count, result["points"]), (3, 50.0))
        draw = np.random.default_rng(1).integers(0, 3, size=(50, 3))[0]
        sums, sizes = np.array([1, 1, 0]), np.array([2, 1, 1])
        self.assertAlmostEqual(groups.sums([1, 0, 1, 0])[0] / groups.sums(np.ones(4))[0],
                               sums[draw].sum() / sizes[draw].sum())

    def test_cost_counts_the_first_verdict_and_every_failed_change(self):
        queries, available = np.array([3, 0, 9, 0]), np.array([10, 10, 10, 2])
        self.assertEqual(sr.spent(queries, available, 5).tolist(), [3, 5, 5, 3])
        self.assertEqual(sr.flipped(queries, 5).tolist(), [True, False, False, False])

    def test_break_even_equalises_the_cost_per_flip(self):
        pages = float(sr.break_even(100, (2.0, 0.9), (4.0, 0.5)))
        self.assertAlmostEqual((100 / pages + 2.0) / 0.9, 4.0 / 0.5)
        self.assertTrue(np.isinf(sr.break_even(100, (4.0, 0.5), (2.0, 0.9))))

    def test_curve_reports_where_the_advantage_ends(self):
        first, second = np.full(40, 2), np.full(40, 7)
        curve = sr.advantage_curve(first, second, sr.Groups([str(i) for i in range(40)], 20, 1), 0.95)
        self.assertEqual((curve["largest_at"], curve["by_limit"]["6"]["points"]), (2, 100.0))
        self.assertEqual([curve[key] for key in ("estimate_within_margin_from", "interval_within_margin_from",
                                                 "no_difference_from")], [7, 7, 7])

    def test_power_and_detectable_effect_agree(self):
        effect = sr.precision(2.0, 0.975)["effect_detected_with_80_percent_power"]
        self.assertAlmostEqual(sr.power(effect, 2.0, 0.975), 0.8)

    def test_headroom_uses_only_the_main_detector(self):
        def row(model, arm, budget, success):
            return {"model": model, "arm": arm, "budget": budget, "success": success, "id": 1, "g": "x"}
        rows = [row("url_char_numeric", *cell) for cell in
                (("V", 5, False), ("V", 20, True), ("M", 5, True), ("M", 20, True))]
        rows.append(row("gradient_boosting", "V", 5, True))
        self.assertEqual(sr.headroom_pages(rows, "id", "g"), [("x", 1.0, 1.0)])


if __name__ == "__main__":
    unittest.main()
