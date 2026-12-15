"""Phish360 training reads only permitted source columns and sealed splits."""

import json
import tempfile
import unittest
from pathlib import Path

import numpy as np

from compphish_impl.phish360_training import (_group_intervals, _paired_recall_comparison, _read_sources,
                                              _validate_config, Phish360TrainingError)

try:
    import pyarrow as pa
    import pyarrow.parquet as pq
except ImportError:
    pa = pq = None


@unittest.skipUnless(pa is not None, "optional pyarrow dependency unavailable")
class Phish360TrainingTests(unittest.TestCase):
    def test_only_train_development_source_features_are_extracted(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            paths = {}
            membership = []
            for label in ("legit", "phish"):
                path = root / f"{label}.parquet"
                pq.write_table(pa.table({
                    "Class": [label] * 3,
                    "URL": [f"https://{label}.example/train", f"http://{label}.example/dev", None],
                    "full_html": ["<html><title>Page</title><body><img src='x'></body></html>",
                                  "<html><title>Home</title><body><form></form></body></html>", None],
                    "folder_name": [("L" if label == "legit" else "P") + str(i) for i in range(3)],
                }), path)
                paths[label] = path
                for i, split in enumerate(("train", "development", "held_out")):
                    membership.append({"row_id": f"{label}:{i}", "label": label,
                                       "group_id": f"g-{label}-{i}", "partition": split})
            cohort = {"rows_total": 6, "partition_rows": {
                "train": {"legit": 1, "phish": 1},
                "development": {"legit": 1, "phish": 1}}}
            intake = {"files": {label: {"rows": 3} for label in paths}}
            config = {"source_columns_read": ["Class", "URL", "full_html"]}
            rows = _read_sources(config, membership, paths, intake, cohort)
            self.assertEqual(len(rows["train"]["labels"]), 2)
            self.assertEqual(len(rows["development"]["labels"]), 2)
            self.assertEqual(len(rows["train"]["numeric"][0]), 12)
            self.assertEqual(rows["development"]["urls"][0], "http://legit.example/dev")

    def test_protocol_rejects_metadata_or_held_out_access(self):
        config = json.loads(Path("configs/phish360_detector_training_v1.json").read_text())
        _validate_config(config)
        config["source_columns_read"].append("folder_name")
        with self.assertRaises(Phish360TrainingError):
            _validate_config(config)
        config["source_columns_read"].remove("folder_name")
        config["held_out_scoring_allowed"] = True
        with self.assertRaises(Phish360TrainingError):
            _validate_config(config)

    def test_group_bootstrap_is_deterministic_and_finite(self):
        labels = np.asarray([0, 1, 0, 1, 0, 1], dtype=np.int8)
        scores = np.asarray([.1, .9, .8, .7, .2, .4])
        groups = ["g0", "g0", "g1", "g1", "g2", "g2"]
        first = _group_intervals(labels, scores, groups, .5, 3, 1000)
        self.assertEqual(first, _group_intervals(labels, scores, groups, .5, 3, 1000))
        self.assertTrue(all(0 <= value <= 1 for interval in first.values() for value in interval))

    def test_paired_comparison_preserves_discordance_arithmetic(self):
        labels = np.asarray([1, 1, 1, 1, 0, 0], dtype=np.int8)
        stronger = np.asarray([.9, .8, .7, .1, .2, .1])
        reference = np.asarray([.9, .2, .1, .7, .1, .1])
        result = _paired_recall_comparison(labels, ["g0", "g1", "g2", "g3", "g0", "g1"],
                                           stronger, .5, reference, .5, 7, 1000)
        self.assertEqual(result["phishing_rows"], 4)
        self.assertEqual((result["both_detected"], result["stronger_only_detected"],
                          result["reference_only_detected"], result["neither_detected"]), (1, 2, 1, 0))
        self.assertEqual(result["recall_gain"], .25)


if __name__ == "__main__":
    unittest.main()
