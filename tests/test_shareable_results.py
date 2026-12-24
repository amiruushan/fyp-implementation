import unittest

from compphish_impl import shareable_results as sh


def step07():
    traces, arms = [], {arm: {str(limit): {"successes": 0} for limit in sh.LIMITS} for arm in ("V", "M")}
    for page in range(6):
        for arm in ("V", "M"):
            for limit in sh.LIMITS:
                success = limit >= 5 and (page < 3 or arm == "M")
                arms[arm][str(limit)]["successes"] += success
                traces.append({"serial": f"secret-{page}", "group": f"domain-{page // 2}", "model": "url_char_numeric",
                               "arm": arm, "budget": limit, "success": success, "history": [{"edit": "path_1"}]})
    return traces, {"models": {"url_char_numeric": {"arms": arms}}}


class ShareableResultTests(unittest.TestCase):
    def test_table_keeps_outcomes_and_drops_identifiers(self):
        rows = sh.source_table(*step07())
        sh.check_reduced(rows)
        self.assertEqual((len(rows), {row["arm"] for row in rows}), (12, {"T", "M"}))
        self.assertNotIn("secret", str(rows))
        self.assertNotIn("domain", str(rows))
        self.assertNotIn("path_1", str(rows))
        self.assertEqual({row["page"] for row in rows}, set(range(1, 7)))
        result = sh.difference(rows, "M", "T", 5, 0.95, detector="url_char_numeric")
        self.assertEqual((result["pages"], result["points"]), (6, 50.0))

    def test_wrong_totals_and_unexpected_values_are_refused(self):
        traces, aggregate = step07()
        aggregate["models"]["url_char_numeric"]["arms"]["M"]["5"]["successes"] += 1
        with self.assertRaises(sh.SharingError):
            sh.source_table(traces, aggregate)
        good = {"page": 1, "group": 1, "detector": "url_char_numeric", "arm": "T", "flipped_5": 1}
        for change in ({"page": "12"}, {"url": "x"}, {"arm": "example.com"}, {"flipped_5": 7}):
            with self.assertRaises(sh.SharingError):
                sh.check_reduced([{**good, **change}])

    def test_renumbering_is_a_permutation(self):
        self.assertEqual(sorted(sh.renumber("abcabc").values()), [1, 2, 3])


if __name__ == "__main__":
    unittest.main()
