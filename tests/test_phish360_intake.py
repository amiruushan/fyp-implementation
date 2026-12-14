"""The external intake returns aggregate evidence without raw sample content."""

import csv
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from compphish_impl.phish360_intake import Phish360IntakeError, audit_phish360

try:
    import pyarrow as pa
    import pyarrow.parquet as pq
except ImportError:
    pa = pq = None


@unittest.skipUnless(pa is not None, "optional pyarrow dependency unavailable")
class Phish360IntakeTests(unittest.TestCase):
    def test_hash_pinned_audit_reports_only_aggregates(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            prior = root / "poc.csv"
            with prior.open("w", newline="") as stream:
                writer = csv.DictWriter(stream, fieldnames=["url"])
                writer.writeheader()
                writer.writerow({"url": "https://shared.example/one"})
            paths = {}
            for name, url in [("legit", "https://clean.example/login"),
                              ("phish", "https://shared.example/one")]:
                path = root / f"{name}.parquet"
                pq.write_table(pa.table({"Class": [name], "URL": [url],
                                         "full_html": ["<html>secret</html>"],
                                         "FLD": ["example"], "folder_name": ["sample"]}), path)
                paths[name] = path
            config = root / "config.json"
            config.write_text(json.dumps({
                "schema_version": 1,
                "files": {name: {"rows": 1, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
                          for name, path in paths.items()},
                "poc_matrix_sha256": hashlib.sha256(prior.read_bytes()).hexdigest(),
            }))
            result = audit_phish360(config, paths["legit"], paths["phish"], prior)
            self.assertEqual(result["overlap"]["exact_poc_url_overlap_rows"], 1)
            self.assertEqual(result["overlap"]["poc_registrable_domain_overlap_rows"], 1)
            self.assertFalse(result["model_scores_computed"])
            self.assertFalse(result["held_out_attack_outcomes_opened"])
            output = json.dumps(result)
            self.assertNotIn("shared.example", output)
            self.assertNotIn("secret", output)
            paths["phish"].write_bytes(b"wrong bytes")
            with self.assertRaises(Phish360IntakeError):
                audit_phish360(config, paths["legit"], paths["phish"], prior)


if __name__ == "__main__":
    unittest.main()
