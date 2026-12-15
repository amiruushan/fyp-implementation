"""Cohort grouping keeps linked records together and excludes prior overlap."""

import csv
import hashlib
import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from compphish_impl.phish360_cohort import Phish360CohortError, build_phish360_cohort

try:
    import pyarrow as pa
    import pyarrow.parquet as pq
except ImportError:
    pa = pq = None


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


@unittest.skipUnless(pa is not None, "optional pyarrow dependency unavailable")
class Phish360CohortTests(unittest.TestCase):
    def test_connected_overlap_and_frozen_membership(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            matrix = root / "poc.csv"
            with matrix.open("w", newline="") as stream:
                writer = csv.DictWriter(stream, fieldnames=["url"])
                writer.writeheader()
                writer.writerow({"url": "https://old.example/start"})
            archive = root / "All_HTML.zip"
            with zipfile.ZipFile(archive, "w") as stream:
                stream.writestr("All_HTML/1.txt", "<html><title>Old</title></html>")
            paths = {}
            sample = {
                "legit": [
                    ("https://old.example/a", "<html><p>one</p></html>"),
                    ("https://fresh.example/b", "<html><p>two</p></html>"),
                    ("https://clean.example/c", "<html><p>three</p></html>"),
                ],
                "phish": [
                    ("https://fresh.example/p", "<html><p>four</p></html>"),
                    ("https://other.example/z", "<html><p>one</p></html>"),
                    ("https://clean.example/c", "<html><p>three</p></html>"),
                ],
            }
            for name, rows in sample.items():
                path = root / f"{name}.parquet"
                pq.write_table(pa.table({"Class": [name] * len(rows),
                                         "URL": [row[0] for row in rows],
                                         "full_html": [row[1] for row in rows]}), path)
                paths[name] = path
            intake = root / "intake.json"
            intake.write_text(json.dumps({"schema_version": 1,
                "files": {name: {"rows": 3, "sha256": digest(path)} for name, path in paths.items()},
                "poc_matrix_sha256": digest(matrix)}))
            config = root / "config.json"
            config.write_text(json.dumps({
                "schema_version": 1,
                "intake_config": "configs/phish360_intake_v1.json",
                "poc_html_zip_sha256": digest(archive),
                "group_rule": "registrable_domain_or_normalized_html_template_v1",
                "exclusion_rule": "whole_component_if_compPhish_domain_or_template_overlap_or_conflicting_exact_content_or_invalid_url",
                "split_seed": "test-seed",
                "split_thresholds": {"train": 0.6, "development": 0.8},
                "claim_scope": "test within-archive",
            }))
            result, membership = build_phish360_cohort(config, intake, paths["legit"],
                paths["phish"], matrix, archive)
            by_id = {row["row_id"]: row for row in membership}
            self.assertEqual(len(membership), 6)
            self.assertEqual(by_id["legit:0"]["partition"], "excluded")
            self.assertEqual(by_id["phish:1"]["partition"], "excluded")
            self.assertEqual(by_id["legit:1"]["group_id"], by_id["phish:0"]["group_id"])
            self.assertEqual(by_id["legit:1"]["partition"], by_id["phish:0"]["partition"])
            self.assertEqual(by_id["legit:2"]["partition"], "excluded")
            self.assertEqual(by_id["phish:2"]["partition"], "excluded")
            self.assertEqual(result["conflicting_exact_url_keys"], 1)
            self.assertEqual(result["conflicting_exact_html_keys"], 2)
            self.assertEqual(result["direct_poc_overlap_rows"], 1)
            self.assertFalse(result["held_out_attack_outcomes_opened"])
            self.assertNotIn("fresh.example", json.dumps(result))
            self.assertNotIn("<html>", json.dumps(membership))
            second, again = build_phish360_cohort(config, intake, paths["legit"],
                paths["phish"], matrix, archive)
            self.assertEqual(result, second)
            self.assertEqual(membership, again)
            paths["phish"].write_bytes(b"changed")
            with self.assertRaises(Phish360CohortError):
                build_phish360_cohort(config, intake, paths["legit"], paths["phish"], matrix, archive)


if __name__ == "__main__":
    unittest.main()
