"""Regression checks for source edits and coupled feature recomputation."""

import unittest

import tldextract

from compphish_impl.feature_edit_audit import _edit, extract_features


class FeatureEditAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.suffix = tldextract.TLDExtract(cache_dir=None, suffix_list_urls=(),
                                          fallback_to_snapshot=True, include_psl_private_domains=False)

    def test_trailing_slashes_still_gain_a_path_slash(self):
        html = "<html><head><title>Example</title></head><body></body></html>"
        for url in ("https://example.org/a/", "https://example.org/a//", "https://example.org/a"):
            before, _ = extract_features(url, html, self.suffix)
            edited_url, edited_html = _edit("append_url_path_segment", url, html, before)
            after, _ = extract_features(edited_url, edited_html, self.suffix)
            self.assertGreater(after["no_of_slashes_inpath"], before["no_of_slashes_inpath"])
            self.assertGreater(after["url_length"], before["url_length"])

    def test_query_edit_recomputes_collateral_url_features(self):
        url = "https://example.org/a?x=1"
        html = "<html><title>Example</title></html>"
        before, _ = extract_features(url, html, self.suffix)
        edited_url, edited_html = _edit("append_url_query_key", url, html, before)
        after, _ = extract_features(edited_url, edited_html, self.suffix)
        self.assertEqual(after["num_query_params"], before["num_query_params"] + 1)
        self.assertGreater(after["url_length"], before["url_length"])

    def test_html_edits_change_only_intended_registered_feature(self):
        url = "https://example.org/"
        html = "<html><head><title>Home</title></head><body><p>Hi</p></body></html>"
        before, _ = extract_features(url, html, self.suffix)
        for edit_name, intended in (("append_inert_image", "no_of_images"),
                                    ("replace_generic_title", "has_missing_title")):
            edited_url, edited_html = _edit(edit_name, url, html, before)
            after, _ = extract_features(edited_url, edited_html, self.suffix)
            changed = {name for name in before if before[name] != after[name]}
            self.assertEqual(changed, {intended})


if __name__ == "__main__":
    unittest.main()
