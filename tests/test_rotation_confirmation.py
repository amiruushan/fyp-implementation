"""Made-up-data checks of the Step 27 confirming test."""

import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import numpy as np
from scipy import stats

from compphish_impl import rotation_confirmation as rc

ROOT = rc.REPO_ROOT
CONFIG_PATH = ROOT / "configs/rotation_confirmation_v1.json"
CONFIG = rc.load_config(CONFIG_PATH)
GRAMMAR = json.loads((ROOT / "configs/compphish_vector_studies_v1.json").read_text())
TRAINING = json.loads((ROOT / "configs/phish360_detector_training_v1.json").read_text())
NAMES = [feature["name"] for feature in GRAMMAR["features"]]


def made_rows(count, prefix, seed):
    rng = np.random.default_rng(seed)
    rows = []
    for i in range(count):
        label = int(i % 2)
        x = []
        for feature in GRAMMAR["features"]:
            signal = rng.normal() + 1.3 * label
            x.append(float(signal > 0.8) if feature["kind"] == "binary" else
                     float(np.round(np.exp(signal + 1))) if feature["kind"] == "integer" else float(abs(signal)))
        rows.append({"group": f"{prefix}{i // 2}", "label": label, "x": x})
    return rows


def small_config():
    config = copy.deepcopy(CONFIG)
    config["pool"].update(pools=3, minimum_learning_groups=30, minimum_recall=0.05)
    config.update(learning_pages=30, learning_draws=2, bootstrap_replicates=200, false_positive_target=0.1)
    return config


class SummaryTests(unittest.TestCase):
    def test_intervals_match_a_direct_calculation(self):
        rng = np.random.default_rng(1)
        sizes = np.ones((40, 300))
        sums = rng.normal(0.2, 0.1, (40, 1)) + rng.normal(0, 0.3, (40, 300))
        result = rc.two_intervals(sums, sizes, CONFIG, 5)
        averages = 100 * sums.mean(axis=1)
        low, high = stats.t.interval(0.9875, 39, averages.mean(), stats.sem(averages))
        np.testing.assert_allclose(result["t_interval"], [low, high])
        self.assertAlmostEqual(result["points"], averages.mean())
        np.testing.assert_allclose(result["resampling_interval"], [low, high], atol=1.5)

    def test_group_weights_follow_pair_counts(self):
        sums, sizes = rc.by_group(np.array([1.0, 0.0, 1.0]), ["b", "a", "b"], {"a": 0, "b": 1, "c": 2})
        self.assertEqual((sums.tolist(), sizes.tolist()), ([0, 2, 0], [1, 2, 0]))

    def test_caught_counts_missed_and_evaded_pages(self):
        test = mock.Mock(page=np.array([0, 0, 2]))
        # Page 0 is found by both detectors, page 1 by none and page 2 by one.
        np.testing.assert_allclose(rc.caught(test, np.array([0.0, 1.0, 0.5]), 3, 2), [0.5, 0, 0.25])


class RuleTests(unittest.TestCase):
    @staticmethod
    def settings(benefit=(20, 30), cue=(15, 20), chance=(14, 21), pool=(-1, 1), half=(1, 3), nine=(4, 9), three=(1, 2)):
        def made(ends):
            return {"points": sum(ends) / 2, "resampling_interval": list(ends),
                    "t_interval": [ends[0] + 0.1, ends[1] - 0.1]}
        contrasts = {"rotation_benefit": made(benefit), "cue_gain": made(cue), "cue_minus_random_cue": made(chance),
                     "pool_cue_gain": made(pool), "cue_gain_minus_half_of_benefit": made(half)}
        return {"boosting_half": {"evaluated_groups": 300, "by_queries": {
                    "2": {"contrasts": contrasts}, "3": {"contrasts": {"cue_gain": made(three)}}}},
                "boosting_nine": {"by_queries": {"2": {"contrasts": {"cue_gain": made(nine)}}}}}

    def test_all_claims(self):
        claims = rc.judge(self.settings(), CONFIG)
        self.assertEqual(claims, {"1_rotation_protects": "supported", "2_truthful_cue_weakens_it": "supported",
                                  "3_pool_cue_does_not": "supported", "word": "undoes",
                                  "4_nine_features": "unclear", "5_two_edited_tries": "no"})
        self.assertEqual(rc.judge(self.settings(half=(-1, 3)), CONFIG)["word"], "weakens")

    def test_one_interval_end_at_the_margin_is_enough_to_fail(self):
        self.assertEqual(rc.judge(self.settings(cue=(5, 20)), CONFIG)["2_truthful_cue_weakens_it"], "inconclusive")
        self.assertEqual(rc.judge(self.settings(chance=(4, 20)), CONFIG)["2_truthful_cue_weakens_it"], "inconclusive")
        self.assertEqual(rc.judge(self.settings(cue=(1, 4)), CONFIG)["2_truthful_cue_weakens_it"], "refuted")
        self.assertEqual(rc.judge(self.settings(pool=(3, 6)), CONFIG)["3_pool_cue_does_not"], "not_supported")
        claims = rc.judge(self.settings(benefit=(4, 30)), CONFIG)
        self.assertEqual((claims["2_truthful_cue_weakens_it"], claims["3_pool_cue_does_not"], claims["word"]),
                         ("not_judged", "not_judged", None))

    def test_a_setting_that_cannot_be_built_is_reported(self):
        settings = self.settings()
        settings["boosting_nine"] = {"not_possible": "x"}
        self.assertEqual(rc.judge(settings, CONFIG)["4_nine_features"], "not_judged")
        self.assertTrue(rc.opening_rule(settings, rc.judge(settings, CONFIG), CONFIG)["open_reserved_pages"])
        settings["boosting_half"] = {"not_possible": "x"}
        claims = rc.judge(settings, CONFIG)
        self.assertEqual(claims["1_rotation_protects"], "not_judged")
        self.assertFalse(rc.opening_rule(settings, claims, CONFIG)["open_reserved_pages"])
        config = small_config()
        config["settings"] = {"boosting_half": {"detector": "logistic_regression", "features_each": 6}}
        config["pool"].update(minimum_recall=1.1, maximum_redraws=1)
        config["detector_params"] = {"logistic_regression": {"C": 10.0}}
        parts = rc.stage_parts("rehearsal", {"train": made_rows(400, "t", 1), "development": made_rows(200, "d", 2)},
                               config)
        with mock.patch.object(rc, "judge", return_value={}):
            result, _ = rc.run_study("rehearsal", parts, config, GRAMMAR, TRAINING, 2)
        self.assertIn("not_possible", result["settings"]["boosting_half"])

    def test_opening_rule(self):
        def opens(settings):
            return rc.opening_rule(settings, rc.judge(settings, CONFIG), CONFIG)["open_reserved_pages"]
        self.assertTrue(opens(self.settings()))
        self.assertFalse(opens(self.settings(cue=(10, 27))))
        self.assertFalse(opens(self.settings(benefit=(4, 30))))
        few = self.settings()
        few["boosting_half"]["evaluated_groups"] = 199
        self.assertFalse(opens(few))


class PageTests(unittest.TestCase):
    def test_group_limit_and_rehearsal_split(self):
        rows = {"train": made_rows(400, "t", 1), "development": made_rows(100, "d", 2)}
        for row in rows["development"][:60]:
            row["group"] = "big"
        parts = rc.stage_parts("rehearsal", rows, CONFIG)
        self.assertEqual(sum(record["group"] == "big" for record in parts["evaluation"]["records"]), 10)
        self.assertEqual((len(parts["train"]["y"]), len(parts["development"]["y"])), (300, 100))
        rows["evaluation"] = made_rows(100, "d", 3)
        with self.assertRaises(rc.ConfirmationError):  # a group in two parts
            rc.stage_parts("final", rows, CONFIG)

    def test_a_reserved_page_in_the_open_file_stops_the_run(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "features.jsonl"
            path.write_text(json.dumps({"partition": "held_out", "group_id": "g", "label": 1,
                                        "numeric_features": [0] * 12}))
            with self.assertRaises(rc.ConfirmationError):
                rc.read_open_pages(path, CONFIG)

    def test_only_reserved_pages_are_parsed(self):
        import pyarrow as pa
        import pyarrow.parquet as pq

        with tempfile.TemporaryDirectory() as folder:
            folder, members, paths = Path(folder), [], {}
            for label in ("legit", "phish"):
                htmls = [f"<title>x</title><form></form><p>{label}{i}</p>" for i in range(5)]
                paths[label] = folder / f"{label}.parquet"
                pq.write_table(pa.table({"Class": [label] * 5, "URL": [f"http://a{i}.com/x" for i in range(5)],
                                         "full_html": htmls}), paths[label])
                members += [{"row_id": f"{label}:{i}", "label": label, "group_id": f"{label}{i}",
                             "partition": "held_out" if i in (1, 3) else "excluded"} for i in range(5)]
            membership = folder / "members.jsonl"
            membership.write_text("\n".join(map(json.dumps, members)))
            config = {"expected_rows": {"held_out": [4, 2]}}
            from compphish_impl import feature_edit_audit
            real, parsed = feature_edit_audit.extract_features, []

            def watched(url, html, suffix):
                parsed.append(html)
                if "phish3" in html:
                    raise ValueError
                return real(url, html, suffix)
            with mock.patch.object(feature_edit_audit, "extract_features", watched):
                rows, unreadable = rc.read_reserved_pages(membership, paths["legit"], paths["phish"], config, NAMES)
            self.assertEqual(len(parsed), 4)
            self.assertTrue(all("1</p>" in html or "3</p>" in html for html in parsed))
            self.assertEqual((unreadable, [row["group"] for row in rows]), (1, ["legit1", "legit3", "phish1"]))
            self.assertEqual(rows[0]["x"][NAMES.index("no_of_forms")], 1)

    def test_count_of_earlier_reads(self):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            older = [{"row_id": f"{label}:{i}", "label": label, "group_id": f"{label}{i}",
                      "partition": "development" if i < 3 else "held_out"} for label in ("legit", "phish")
                     for i in range(5)]
            current = [{"row_id": row["row_id"], "partition": "held_out"} for row in older]
            for name, rows in (("older", older), ("current", current)):
                (folder / name).write_text("\n".join(map(json.dumps, rows)))
            (folder / "pilot").write_text(json.dumps({
                "membership_sha256": hashlib.sha256((folder / "older").read_bytes()).hexdigest(),
                "sample_seed": "s", "sample_per_label": 2}))
            self.assertEqual(rc.count_earlier_reads(folder / "older", folder / "current", folder / "pilot"),
                             {"reserved_pages": 10, "read_in_step_12": 6, "sampled_pages": 4,
                              "features_computed_in_step_12": 4})


class GuardTests(unittest.TestCase):
    def test_rehearsal_has_no_way_to_name_the_archives(self):
        for option in ("--phish", "--legit", "--membership"):
            with self.assertRaises(SystemExit), mock.patch("sys.stderr"):
                rc.main(["rehearsal", "--config", "a", "--candidate-grammar", "a", "--training-config", "a",
                         "--features", "a", "--output-dir", "a", option, "b"])

    def test_final_needs_a_passing_committed_rehearsal(self):
        with tempfile.TemporaryDirectory() as folder:
            path, marker = Path(folder) / "r.json", Path(folder) / "marker"
            good = {"stage": "rehearsal", "config_sha256": rc.CONFIG_SHA256, "code_sha256": rc.code_hashes(),
                    "versions": {}, "opening_rule": {"open_reserved_pages": True}}
            with (mock.patch.object(rc, "committed", return_value=True), mock.patch.object(rc, "MARKER", marker),
                  mock.patch.object(rc.step20, "_versions", return_value={})):
                path.write_text(json.dumps(good))
                rc.check_rehearsal(path, CONFIG_PATH)
                for change in ({"opening_rule": {"open_reserved_pages": False}}, {"code_sha256": {}},
                               {"config_sha256": "0"}, {"stage": "final"}, {"versions": {"numpy": "1"}}):
                    path.write_text(json.dumps(good | change))
                    with self.assertRaises(rc.ConfirmationError):
                        rc.check_rehearsal(path, CONFIG_PATH)
                path.write_text(json.dumps(good))
                marker.write_text("")
                with self.assertRaises(rc.ConfirmationError):
                    rc.check_rehearsal(path, CONFIG_PATH)
            with self.assertRaises(rc.ConfirmationError):  # not committed
                rc.check_rehearsal(path, CONFIG_PATH)


class EndToEndTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.config = small_config()
        cls.config["settings"] = {key: cls.config["settings"][key]
                                  for key in ("boosting_half", "boosting_nine", "logistic_same")}
        cls.config["detector_params"]["gradient_boosting"]["n_estimators"] = 40
        cls.rows = {"train": made_rows(900, "t", 1), "development": made_rows(300, "d", 2)}
        cls.parts = rc.stage_parts("rehearsal", cls.rows, cls.config)
        cls.result, cls.private = rc.run_study("rehearsal", cls.parts, cls.config, GRAMMAR, TRAINING, 1)

    def test_result_is_complete(self):
        json.dumps(self.result)
        for label, setting in self.result["settings"].items():
            self.assertEqual(len(setting["pools"]), 3)
            pairs = sum(len(pool["test"].page) * 7 + len(pool["test_average"].page) * 2 for pool in self.private[label])
            self.assertEqual(setting["replayed_orders"], 2 * pairs)
        self.assertIn("open_reserved_pages", self.result["opening_rule"])

    def test_reported_numbers_follow_from_the_saved_orders(self):
        pools, setting = self.private["boosting_half"], self.result["settings"]["boosting_half"]
        gains, caught, phishing = [], [], int(self.parts["evaluation"]["y"].sum())
        for pool in pools:
            won = {arm: [] for arm in ("pool_cue", "pool_none")}
            for arm, values in won.items():
                for i in range(len(pool["test"].page)):
                    first = pool["orders"][arm][:, i, 0]
                    values.append(np.mean([k >= 0 and pool["test"].pages.flips[i, k] for k in first]))
            gains.append(100 * (np.mean(won["pool_cue"]) - np.mean(won["pool_none"])))
            caught.append(100 * sum(1 - value for value in won["pool_cue"]) / (4 * phishing))
        contrast = setting["by_queries"]["2"]["contrasts"]["cue_gain"]
        np.testing.assert_allclose(contrast["by_pool"], gains)
        self.assertAlmostEqual(contrast["points"], np.mean(gains))
        self.assertAlmostEqual(setting["share_still_caught"]["pool_cue"]["points"], np.mean(caught))

    def test_average_detector_cue_equals_the_pool_cue(self):
        for pool in self.private["boosting_half"]:
            shared = dict(zip(pool["test"].page.tolist(), pool["test"].pool_cue))
            own = dict(zip(pool["test_average"].page.tolist(), pool["test_average"].cue))
            same = [shared[page] == own[page] for page in shared.keys() & own.keys()]
            self.assertGreater(np.mean(same), 0.99)

    def test_same_seed_gives_the_same_result_and_stages_differ(self):
        inputs = rc.shared_inputs(self.parts, GRAMMAR)
        again = rc.run_pool(self.parts, self.config["settings"]["boosting_half"], self.config, TRAINING, inputs,
                            [self.config["stages"]["rehearsal"]["seed"], "boosting_half", 0])
        first = self.private["boosting_half"][0]
        for arm in first["orders"]:
            np.testing.assert_array_equal(first["orders"][arm], again["orders"][arm])
        other = rc.fit_pool(self.parts, self.config["settings"]["boosting_half"], self.config, TRAINING,
                            [self.config["stages"]["final"]["seed"], "boosting_half", 0])[1]
        self.assertNotEqual([d["features"] for d in other], [d["features"] for d in first["detectors"]])

    def test_changed_order_is_rejected(self):
        pool = self.private["boosting_half"][0]
        orders = {"x": pool["orders"]["pool_none"].copy()}
        orders["x"][0, 0, 1] = orders["x"][0, 0, 0]
        with self.assertRaises(ValueError):
            rc.recount(pool["test"], orders, self.config)


if __name__ == "__main__":
    unittest.main()
