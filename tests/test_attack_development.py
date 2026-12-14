"""Tests for the Step 7 source grammar and train-only binary feedback prior."""

import unittest

import tldextract

from compphish_impl.attack_development import _proposals, fit_binary_prior
from compphish_impl.attack_verification import TraceVerificationError, verify_attack_traces
from compphish_impl.feature_edit_audit import extract_features


GRAMMAR = {"path": ["help/", "account/overview/", "security/update/profile/"],
           "query": ["lang=en", "view=compact", "page=2"],
           "image_counts": [1, 2, 3], "title": "Account information"}


class AttackDevelopmentTests(unittest.TestCase):
    def test_source_proposals_are_independent_and_reextract_all_collateral_features(self):
        suffix = tldextract.TLDExtract(cache_dir=None, suffix_list_urls=(), fallback_to_snapshot=True,
                                       include_psl_private_domains=False)
        url = "https://example.org/login"
        html = "<html><head><title>Home</title></head><body><form></form></body></html>"
        baseline, _ = extract_features(url, html, suffix)
        names = list(baseline)
        proposals = _proposals(url, html, baseline, names, GRAMMAR, suffix)
        self.assertEqual(len(proposals), 10)
        self.assertEqual(len({item["id"] for item in proposals}), 10)
        for item in proposals:
            self.assertIn(item["target"], item["changes"])
            self.assertEqual(item["numeric"][names.index("uses_https")], 1)
            self.assertEqual(item["numeric"][names.index("no_of_forms")], 1)
        self.assertEqual(next(item for item in proposals if item["id"] == "image_3")
                         ["numeric"][names.index("no_of_images")], 3)
        self.assertEqual(next(item for item in proposals if item["id"] == "query_0")
                         ["numeric"][names.index("num_query_params")], 1)
        self.assertEqual(next(item for item in proposals if item["id"] == "title_0")
                         ["numeric"][names.index("has_missing_title")], 0)

    def test_history_filters_train_binary_profiles_without_scores(self):
        profiles = ([{"context": (0, 0, 0), "outcomes": {"a": True, "b": False, "c": True}}] * 25
                    + [{"context": (0, 0, 0), "outcomes": {"a": False, "b": True, "c": False}}] * 25)
        prior = fit_binary_prior(profiles, (0, 0, 0))
        self.assertAlmostEqual(prior(("b", "c"), ()) ["b"], prior(("b", "c"), ()) ["c"])
        self.assertGreater(prior(("b", "c"), (("a", True),))["b"],
                           prior(("b", "c"), (("a", True),))["c"])
        with self.assertRaises(ValueError):
            prior(("b",), (("a", False),))

    def test_trace_verifier_rejects_impossible_query_count(self):
        trace = {"model": "logistic_regression", "serial": "1", "arm": "V", "budget": 2,
                 "candidate_ids": ["a", "b", "c", "d", "e"], "history": [{"edit": "a", "verdict": False}],
                 "queries": 3, "success": True, "stop_reason": "flipped_negative", "cpu_seconds": 0.0}
        with self.assertRaises(TraceVerificationError):
            verify_attack_traces({"budgets_including_initial": [2], "row_trace_count": 1}, [trace])


if __name__ == "__main__":
    unittest.main()
