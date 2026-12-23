"""Step 21: richer source edits and the two-stage Phish360 study, on made-up pages only."""

import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

import numpy as np
import tldextract

from compphish_impl import phish360_cue_aware_study as study
from compphish_impl import source_edits as se
from compphish_impl.cue_aware_verification import CueAwareVerificationError, verify_source_run
from compphish_impl.feature_edit_audit import extract_features

try:
    import pyarrow as pa
    import pyarrow.parquet as pq
except ImportError:
    pa = pq = None

ROOT = Path(__file__).resolve().parents[1]
SUFFIX = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, include_psl_private_domains=False)
WORDS = ["about", "news", "contact", "products", "support", "blog", "company", "careers",
         "media", "events", "team", "privacy"]
SPEC = json.loads((ROOT / "configs/phish360_source_edits_v1.json").read_text())
CONFIG = json.loads((ROOT / "configs/phish360_cue_aware_source_v1.json").read_text())
STEP14 = json.loads((ROOT / "configs/phish360_detector_training_v1.json").read_text())
REGISTRY = {"features": [{"name": name, "type": "boolean" if name.startswith(("has_", "uses_")) else "number"}
                         for name in study.NAMES]}


class SourceEditTests(unittest.TestCase):
    def setUp(self):
        self.edits = se.edit_list(SPEC, WORDS)

    def test_list_has_40_to_60_distinct_edits(self):
        self.assertTrue(40 <= len(self.edits) <= 60, len(self.edits))
        self.assertEqual(len({json.dumps({k: v for k, v in edit.items() if k != "id"}, sort_keys=True)
                              for edit in self.edits}), len(self.edits))

    def test_second_version_has_no_stacked_edits(self):
        spec = json.loads((ROOT / "configs/phish360_source_edits_v2.json").read_text())
        self.assertEqual(len(set(spec["words"]["list"])), 60)
        edits = se.edit_list(spec, spec["words"]["list"])
        self.assertEqual(len(edits), 40)
        self.assertTrue(all(len(edit) == 2 for edit in edits))
        study.load_settings(ROOT / "configs/phish360_cue_aware_source_v1.json",
                            ROOT / "configs/phish360_source_edits_v2.json")

    def test_combined_features_equal_full_extraction(self):
        pages = [("http://a1.example/x/login.php?id=4", "<html><body><script>go()</script><img src=a></body></html>"),
                 ("https://b.example", "<html><head><title>Bank</title></head><body><form></form></body></html>"),
                 ("https://c.example/p#top", "plain &#169 text")]
        for url, html in pages:
            baseline, candidates = se.page_candidates(url, html, self.edits, study.NAMES, SUFFIX)
            full, _ = extract_features(url, html, SUFFIX)
            self.assertEqual(baseline, [float(full[name]) for name in study.NAMES])
            for edit, candidate in zip(self.edits, candidates, strict=True):
                new_url, new_html = se.edited_url(url, edit), se.edited_html(html, edit, full["has_missing_title"] == 1)
                self.assertEqual(candidate is None, new_url is None or new_html is None)
                if candidate is not None:
                    expected, _ = extract_features(new_url, new_html, SUFFIX)
                    self.assertEqual(candidate["numeric"], [float(expected[name]) for name in study.NAMES])
                    self.assertEqual(candidate["url"].split("/")[:3], new_url.split("/")[:3])

    def test_edits_keep_domain_scripts_and_visible_text(self):
        html = "<html><head><title></title></head><body><script>a()</script>Hello</body></html>"
        for edit in self.edits:
            changed = se.edited_html(html, edit, True)
            soup, _ = se._soup(changed)
            self.assertEqual([str(tag) for tag in soup.find_all("script")], ["<script>a()</script>"])
            self.assertTrue(all("display:none" in tag["style"] for tag in soup.find_all(["img", "form"])))
        self.assertEqual(se.edited_url("https://x.example/a", {"path": ["news"], "query": ["blog"]}),
                         "https://x.example/a/news/?blog=1")
        self.assertIsNone(se.edited_url("https://x.example/?blog=2", {"query": ["blog"]}))
        self.assertFalse(se.is_editable("https://user:pw@x.example/"))

    def test_edits_answer_the_right_cues(self):
        targets = se.edit_targets(self.edits, study.CUES)
        by_id = {edit["id"]: {study.CUES[j] for j in np.flatnonzero(row)} for edit, row in zip(self.edits, targets)}
        self.assertEqual(by_id["path_0"], {"no_of_slashes_inpath", "url_wording"})
        self.assertEqual(by_id["image_0"], {"no_of_images"})
        self.assertEqual(by_id["path_0+image_0"] if "path_0+image_0" in by_id else by_id["path_0+image_1"],
                         {"no_of_slashes_inpath", "url_wording", "no_of_images"})

    def test_benign_words_count_groups_once(self):
        urls = ["https://a.example/rare/rare/"] * 9 + [f"https://{i}.example/common/" for i in range(6)]
        groups = ["one"] * 9 + [str(i) for i in range(6)]
        self.assertEqual(se.benign_words(urls, groups, 1), ["common"])
        with self.assertRaises(se.SourceEditError):
            se.benign_words(urls, groups, 2)


@unittest.skipUnless(pa is not None, "optional pyarrow dependency unavailable")
class TwoStageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        root = Path(cls.directory.name)
        rng = np.random.default_rng(0)
        rows, htmls = [], []
        for i in range(1500):
            phishing = i % 2
            words = rng.choice(["login", "verify", "secure", "account", "update"] if phishing and rng.random() < .8
                               else WORDS, size=rng.integers(1, 4))
            url = (f"http{'s' if rng.random() < .5 else ''}://site{i}.example/" + "/".join(words)
                   + (f"?id={rng.integers(99)}" if rng.random() < .4 else ""))
            html = (("" if rng.random() < .6 * phishing + .1 else "<title>Shop</title>")
                    + "<img src='x'>" * int(rng.integers(0, 3 if phishing else 9)) + "<p>text</p>")
            features, _ = extract_features(url, html, SUFFIX)
            partition = "train" if i < 1200 else "development"
            row = {"row_id": f"{'phish' if phishing else 'legit'}:{i // 2}", "group_id": f"g{i // 2 * 2 + phishing}",
                   "partition": partition, "label": phishing, "url": url,
                   "html_sha256": hashlib.sha256(html.encode()).hexdigest(),
                   "numeric_features": [float(features[name]) for name in study.NAMES]}
            rows.append(row)
            if phishing:
                htmls.append(html)
        cls.features, cls.phish = root / "features.jsonl", root / "phish.parquet"
        cls.features.write_text("".join(json.dumps(row) + "\n" for row in rows))
        pq.write_table(pa.table({"full_html": htmls}), cls.phish)
        cls.config = {**CONFIG, "learning_pages": 60, "minimum_learning_pages": 40, "learning_draws": 2,
                      "random_cue_draws": 4, "attacker_share_fpr_target": .1,
                      "bootstrap": {**CONFIG["bootstrap"], "replicates": 500}}
        cls.models = root / "models"
        cls.design = study.run_design(cls.config, SPEC, STEP14, REGISTRY, cls.features, cls.phish, cls.models, 1)
        # Force the gate open: made-up pages need not offer enough room.
        cls.design = json.loads(json.dumps(cls.design))
        cls.passed = {**cls.design, "design_passed": True}
        cls.summary, cls.pages, cls.orders = study.run_evaluation(
            cls.config, cls.passed, cls.features, cls.phish, cls.models, 1)
        cls.summary, cls.pages, cls.orders = json.loads(json.dumps([cls.summary, cls.pages, cls.orders]))

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

    def test_design_reports_room_from_attacker_pages_only(self):
        self.assertEqual(self.design["development_rows_scored"], 0)
        self.assertEqual(self.design["groups"]["attacker_share"], 300)
        room = self.design["detectors"]["url_char_numeric"]["room"]
        self.assertAlmostEqual(room["room_points"],
                               room["perfect_hint_success_percent"] - room["trained_success_percent"])
        self.assertNotIn("g1", json.dumps(self.design["detectors"]))

    def test_diagnostics_account_for_every_reachable_page(self):
        detector = self.design["detectors"]["url_char_numeric"]
        found = detector["edit_diagnostics"]
        self.assertEqual(sum(found["pages_where_edit_lowers_score_most"].values()), detector["detected_pages"])
        self.assertEqual(found["smallest_cover_greedy"][-1]["pages_flipped_so_far"], found["reachable_pages"])
        self.assertEqual(max(found["flips_per_edit"].values()),
                         found["smallest_cover_greedy"][0]["pages_flipped_so_far"])

    def test_split_keeps_groups_whole(self):
        rows = study.read_rows(self.features, "train")
        detector, attacker = study.split_training(rows, .25, "seed")
        self.assertFalse({row["group_id"] for row in detector} & {row["group_id"] for row in attacker})
        self.assertEqual(len(detector) + len(attacker), len(rows))

    def test_failed_design_blocks_evaluation(self):
        with self.assertRaises(study.SourceStudyError):
            study.run_evaluation(self.config, {**self.design, "design_passed": False},
                                 self.features, self.phish, self.models, 1)

    def test_held_out_rows_are_refused(self):
        path = Path(self.directory.name) / "bad.jsonl"
        path.write_text(json.dumps({"partition": "held_out"}) + "\n")
        with self.assertRaises(study.SourceStudyError):
            study.read_rows(path, "train")

    def test_verifier_accepts_the_run_and_rejects_changes(self):
        verify_source_run(self.config, self.summary, self.pages, self.orders)
        self.assertNotIn("phish:", json.dumps(self.summary))
        changed = copy.deepcopy(self.summary)
        changed["detectors"]["url_char_numeric"]["contrasts"][study.MAIN_CONTRAST]["difference_points"] += 1
        with self.assertRaises(CueAwareVerificationError):
            verify_source_run(self.config, changed, self.pages, self.orders)
        changed = copy.deepcopy(self.summary)
        changed["detectors"]["url_char_numeric"]["cue_coverage"] = .123
        with self.assertRaises(CueAwareVerificationError):
            verify_source_run(self.config, changed, self.pages, self.orders)

    def test_wording_cue_matches_the_detector(self):
        import joblib
        model = joblib.load(self.models / "url_char_numeric.joblib")
        X, urls, _ = study._arrays(study.read_rows(self.features, "development")[:50])
        numeric = model[0].named_transformers_["numeric"].transform(X) @ model[-1].coef_[0][:len(study.NAMES)]
        total = numeric + study.wording_contribution(model, urls) + model[-1].intercept_[0]
        np.testing.assert_allclose(total, model.decision_function(study._model_inputs("url_char_numeric", X, urls)))
        info = self.design["detectors"]["url_char_numeric"]
        reductions = study.cue_reductions("url_char_numeric", model, X, urls, np.array(info["references"]),
                                          info["wording_reference"])
        expected = 1 / (1 + np.exp(-total)) - 1 / (1 + np.exp(-(
            numeric + model[-1].intercept_[0] + info["wording_reference"])))
        np.testing.assert_allclose(reductions[:, study.WORDING], expected, atol=1e-12)

    def test_evaluation_repeats_exactly(self):
        again = study.run_evaluation(self.config, self.passed, self.features, self.phish, self.models, 1)
        self.assertEqual(json.loads(json.dumps(again[0])), self.summary)


if __name__ == "__main__":
    unittest.main()
