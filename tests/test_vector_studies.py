"""Synthetic checks of the Step 19 matched cue studies."""

import copy
import csv
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import joblib
import numpy as np

from audit.verify_original_vector_saved import grouped_interval as audit_interval
from compphish_impl import vector_studies as vs
from compphish_impl.detector_training import _fit, _metrics, _numeric_model
from compphish_impl.vector_study_verification import (VectorVerificationError,
                                                      verify_vector_studies)

CONFIG_PATH = Path(__file__).resolve().parents[1] / "configs/compphish_vector_studies_v1.json"
CONFIG = vs.load_config(CONFIG_PATH)
FEATURES = CONFIG["features"]
NAMES = [feature["name"] for feature in FEATURES]
BOOSTING = {"seed": 20261121, "reference": {"gradient_boosting": {
    "learning_rate": 0.05, "min_samples_leaf": 20, "subsample": 1.0}}}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class CueAndGrammarTests(unittest.TestCase):
    def test_changed_config_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.json"
            path.write_text(CONFIG_PATH.read_text().replace("10000", "9999"))
            with self.assertRaises(vs.VectorStudyError):
                vs.load_config(path)

    def test_endpoints_round_inward_and_binary_toggles(self):
        features = [{"kind": "integer"}, {"kind": "real"}, {"kind": "binary"}]
        train = np.column_stack([np.arange(12), np.arange(12) / 10, np.arange(12) % 2])
        endpoints = vs.candidate_endpoints(train, features, [0.05, 0.95])
        self.assertEqual(endpoints[0], (1.0, 10.0))  # raw quantiles are 0.55 and 10.45
        self.assertAlmostEqual(endpoints[1][0], 0.055)
        self.assertEqual(vs.available_values(np.array([1.0, 0.5, 1.0]), endpoints)[0], (10.0,))
        self.assertEqual(vs.available_values(np.array([1.0, 0.5, 1.0]), endpoints)[2], (0.0,))

    def test_cue_changes_order_but_not_the_candidate_set(self):
        values = [(1.0, 9.0), (), (0.0,), (2.0, 3.0)]
        plain = list(vs.candidate_edits(values, None, 1))
        cued = list(vs.candidate_edits(values, 3, 1))
        self.assertEqual(plain[:2], [((0, 1.0),), ((0, 9.0),)])
        self.assertEqual(cued[:3], [((3, 2.0),), ((3, 3.0),), ((0, 1.0),)])
        self.assertEqual(set(plain), set(cued))
        pairs = list(vs.candidate_edits(values, 3, 2))
        self.assertEqual(pairs[:5], cued)
        self.assertEqual(pairs[5], ((3, 2.0), (0, 1.0)))
        with self.assertRaises(vs.VectorStudyError):
            next(vs.candidate_edits(values, 1, 1))

    def test_model_cue_needs_a_positive_reduction_and_breaks_ties_by_order(self):
        x, references = np.array([1.0, 2.0, 3.0, 4.0]), np.array([0.0, 0.0, 0.0, 4.0])
        reductions = np.array([0.2, 0.2, -0.1, 0.9])
        self.assertEqual(vs.model_cue([0, 1, 2, 3], x, reductions, references, 1e-12), 0)
        self.assertIsNone(vs.model_cue([2, 3], x, reductions, references, 1e-12))

    def test_arm_cues_are_distinct_and_in_the_assigned_family(self):
        rng = np.random.default_rng(3)
        values = [(0.0, 1.0)] * len(FEATURES)
        for study, other in (("first_available", "S"), ("random_distinct", "R")):
            spec = CONFIG["studies"][study]
            matched_count = 0
            for serial in map(str, range(200)):
                family = vs.assigned_family(serial, spec["family_seed"], FEATURES)
                cues, matched = vs.choose_cues(
                    study, spec, serial, np.full(12, 0.5), rng.normal(size=12), np.zeros(12),
                    values, FEATURES, 1e-12)
                if len(family) == 1:
                    self.assertFalse(matched)
                if matched:
                    matched_count += 1
                    self.assertNotEqual(cues["M"], cues[other])
                    self.assertTrue({cues["M"], cues[other]} <= set(family))
            self.assertGreater(matched_count, 50)

    def test_search_counts_initial_verdict_and_stops_at_first_flip(self):
        edits = ["a", "b", "c", "d", "e"]
        self.assertEqual(vs.run_search(edits, lambda e: e != "d", 5), (True, 5))
        self.assertEqual(vs.run_search(edits, lambda e: e != "e", 5), (False, 5))
        self.assertEqual(vs.run_search(edits, lambda e: e != "a", 5), (True, 2))
        self.assertEqual(vs.run_search(edits, lambda e: True, 40), (False, 6))
        with self.assertRaises(TypeError):
            vs.run_search(edits, lambda e: 0.4, 5)

    def test_interval_matches_the_audit_recipe(self):
        groups = {"b": [1, 0, 1], "a": [-1], "c": [0, 0], "d": [1]}
        self.assertEqual(vs.grouped_interval(groups, 20261123, 500, [0.0125, 0.9875]),
                         audit_interval(groups, 20261123, 500))


class EndToEndTests(unittest.TestCase):
    """Run the whole command path on made-up rows with a small, patched config."""

    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory()
        root = Path(cls.folder.name)
        rng = np.random.default_rng(11)
        rows = []
        for i in range(2400):
            label = int(rng.random() < 0.5)
            # Signal sits in features late in registry order, so cue order matters.
            x = [int(rng.poisson(40 + 2 * label)), int(rng.poisson(2)),
                 int(rng.poisson(0.5 + 1.2 * label)), rng.beta(2, 12), rng.beta(1, 20),
                 rng.normal(4 + 0.5 * label, 0.4), int(rng.random() < 0.05 + 0.1 * label),
                 int(rng.random() < 0.9 - 0.5 * label), int(rng.poisson(1)),
                 int(rng.poisson(14 - 6 * label)), int(rng.random() < 0.1 + 0.3 * label),
                 int(rng.random() < 0.3)]
            group = i // 2
            split = ("train", "train", "train", "development", "final")[group % 5]
            newer = "test" if group % 5 == 0 else "development" if group % 5 == 1 else "train"
            rows.append((i, group, label, split, newer, x))
        cls.matrix, cls.newer = root / "matrix.csv", root / "newer.csv"
        with cls.matrix.open("w", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(["serial_number", "label", "split", "group_id", "included_primary", *NAMES])
            for i, group, label, split, _, x in rows:
                writer.writerow([i, label, split, f"g{group}", 1, *x])
            writer.writerow([9999, 1, "train", "g0", 0, *rows[0][5]])
        with cls.newer.open("w", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(["serial_number", "group_id", "label", "new_split"])
            for i, group, label, _, newer, _ in rows:
                writer.writerow([i, f"g{group}", label, newer])
        cls.registry = root / "registry.json"
        kinds = {"binary": "boolean", "integer": "integer", "real": "float"}
        cls.registry.write_text(json.dumps({"features": [
            {"name": f["name"], "type": kinds[f["kind"]], "family": f["family"].upper()}
            for f in FEATURES]}))

        cls.config = copy.deepcopy(CONFIG)
        cls.config["input_sha256"]["newer_split"] = digest(cls.newer)
        cls.config["bootstrap"]["replicates"] = 300
        for study, column in (("first_available", 3), ("random_distinct", 4)):
            cls.config["studies"][study]["expected_rows"] = {
                role: sum(row[column] == split for row in rows)
                for split, role in vs.SPLIT_NAMES[cls.config["studies"][study]["split"]].items()}
        cls.config_path = root / "config.json"
        cls.config_path.write_text(json.dumps(cls.config))

        def part(split):
            chosen = [row for row in rows if row[3] == split]
            return np.array([row[5] for row in chosen], float), np.array([row[2] for row in chosen])
        step05 = {"input_sha256": {"matrix": digest(cls.matrix), "registry": digest(cls.registry)},
                  "models": {}}
        for name, params in (("logistic_regression", {"C": 10.0}),
                             ("gradient_boosting", {"max_depth": 3, "n_estimators": 200})):
            model = _numeric_model(name, params, BOOSTING)
            _fit(model, *part("train"))
            joblib.dump(model, root / f"{name}.joblib")
            X, y = part("development")
            step05["models"][name] = {"model_sha256": digest(root / f"{name}.joblib"),
                                      "development": _metrics(model.predict_proba(X)[:, 1], y, 0.02)}
        cls.step05 = root / "step05.json"
        cls.step05.write_text(json.dumps(step05))
        cls.root = root
        cls.aggregate, cls.traces, cls.models = cls.run_studies()
        cls.saved = json.loads(json.dumps(cls.traces))

    @classmethod
    def tearDownClass(cls):
        cls.folder.cleanup()

    @classmethod
    def run_studies(cls):
        with (mock.patch.object(vs, "CONFIG_SHA256", digest(cls.config_path)),
              mock.patch.object(vs, "_versions", return_value={})):
            return vs.run_vector_studies(cls.config_path, cls.matrix, cls.registry, cls.newer,
                                         cls.step05, cls.root)

    def test_saved_traces_reproduce_the_aggregate(self):
        result = verify_vector_studies(self.config, json.loads(json.dumps(self.aggregate)), self.saved)
        self.assertEqual(len(result["verified_contrasts"]), 4)
        self.assertEqual(set(self.models), set(vs.MODELS))
        for study in self.aggregate["studies"].values():
            for model in study["models"].values():
                self.assertGreater(model["matched_rows"], 10)
                self.assertLess(model["matched_rows"], model["detected_starts"])
        # The checks are only informative if some paired outcomes differ.
        contrasts = [model["primary"] for study in self.aggregate["studies"].values()
                     for model in study["models"].values()]
        self.assertTrue(all(contrast["M_only"] > 0 for contrast in contrasts))
        self.assertTrue(any(contrast.get("S_only", 0) + contrast.get("R_only", 0) > 0
                            for contrast in contrasts))

    def test_rerun_is_identical(self):
        aggregate, traces, _ = self.run_studies()
        self.assertEqual(aggregate, self.aggregate)
        self.assertEqual(traces, self.traces)

    def test_arms_agree_once_every_one_coordinate_candidate_is_tried(self):
        for row in self.saved:
            self.assertEqual(len({arm["cells"]["1x40"][0] for arm in row["arms"].values()}), 1)

    def test_saved_verdicts_match_direct_model_calls(self):
        with self.matrix.open(newline="") as stream:
            vectors = {row["serial_number"]: [float(row[name]) for name in NAMES]
                       for row in csv.DictReader(stream)}
        rows = [row for row in self.saved if row["study"] == "random_distinct"]
        for row in rows[:20]:
            threshold = self.aggregate["studies"][row["study"]]["models"][row["model"]]["detector"]["threshold"]
            for arm in row["arms"].values():
                for name, value, positive in arm["one_coordinate_history"]:
                    x = np.array([vectors[row["serial"]]])
                    x[0, NAMES.index(name)] = value
                    score = self.models[row["model"]].predict_proba(x)[0, 1]
                    self.assertEqual(bool(score >= threshold), positive)

    def test_verifier_rejects_a_changed_outcome(self):
        for change in ("outcome", "missing", "cue"):
            traces = copy.deepcopy(self.saved)
            row = next(row for row in traces if row["matched"])
            if change == "outcome":
                cell = row["arms"]["M"]["cells"]["1x5"]
                cell[0] = not cell[0]
            elif change == "missing":
                traces.remove(row)
            else:
                row["arms"]["M"]["one_coordinate_history"].reverse()
                row["arms"]["M"]["cue"] = "none_of_these"
            with self.assertRaises(VectorVerificationError):
                verify_vector_studies(self.config, self.aggregate, traces)

    def test_aggregate_has_no_row_identifiers(self):
        text = json.dumps(self.aggregate)
        self.assertNotIn('"serial"', text)
        self.assertNotIn('"g1"', text)

    def test_group_crossing_partitions_is_rejected(self):
        records = vs.read_matrix(self.matrix, NAMES)
        assignment = {record["serial"]: record["split"] for record in records}
        assignment["0"] = "final"
        with self.assertRaises(vs.VectorStudyError):
            vs.partition(records, assignment, vs.SPLIT_NAMES["original"],
                         self.config["studies"]["first_available"]["expected_rows"])


if __name__ == "__main__":
    unittest.main()
