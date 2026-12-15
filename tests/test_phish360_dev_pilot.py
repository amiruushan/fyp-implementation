"""The development pilot skips held-out content and rejects changed membership."""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from compphish_impl.phish360_dev_pilot import Phish360PilotError, audit_phish360_development

try:
    import pyarrow as pa
    import pyarrow.parquet as pq
except ImportError:
    pa = pq = None


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


@unittest.skipUnless(pa is not None, "optional pyarrow dependency unavailable")
class Phish360PilotTests(unittest.TestCase):
    def test_held_out_html_is_not_parsed_and_hash_is_checked(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            phrase = " ".join(f"word{i}" for i in range(40))
            html = f"<html><head><title>Home</title></head><body>{phrase}</body></html>"
            paths = {}
            for label, urls, pages, partitions in (
                ("legit", ["https://fresh.example/a", "https://other.example/b"],
                 [html, html], ["development", "train"]),
                ("phish", ["http://third.example/p", "https://sealed.example/q"],
                 ["<html><title>Home</title><body>sample</body></html>", None],
                 ["development", "held_out"]),
            ):
                path = root / f"{label}.parquet"
                pq.write_table(pa.table({"URL": urls, "full_html": pages,
                    "folder_name": [("L" if label == "legit" else "P") + str(i) for i in range(2)],
                    "dataset_name": ["Phish360"] * 2,
                    "SSL": [url.startswith("https:") for url in urls]}), path)
                paths[label] = path
            membership = root / "membership.jsonl"
            records = [{"row_id": f"{label}:{i}", "label": label,
                        "partition": partition, "group_id": f"g-{label}-{i}"}
                       for label, partitions in (("legit", ["development", "train"]),
                                                 ("phish", ["development", "held_out"]))
                       for i, partition in enumerate(partitions)]
            membership.write_text("".join(json.dumps(row) + "\n" for row in records))
            config = root / "config.json"
            config.write_text(json.dumps({"schema_version": 1,
                "membership_sha256": digest(membership), "source_split": ["train", "development"],
                "edit_split": "development", "sample_per_label": 1,
                "sample_seed": "test", "edits": ["append_url_path_segment", "append_url_query_key",
                    "append_inert_image", "replace_generic_title"],
                "near_duplicate_screen": {"max_visible_chars": 100000,
                    "minimum_shingles": 20, "shingle_tokens": 5, "sketch_size": 256,
                    "max_bucket_rows": 100, "maximum_hamming_distance": 3,
                    "minimum_sketch_jaccard": 0.9}}))
            intake = root / "intake.json"
            intake.write_text(json.dumps({"files": {label: {"rows": 2, "sha256": digest(path)}
                                                    for label, path in paths.items()}}))
            cohort = root / "cohort.json"
            cohort.write_text(json.dumps({"rows_total": 4, "private_membership_sha256": digest(membership)}))
            result = audit_phish360_development(config, intake, cohort, membership,
                                                paths["legit"], paths["phish"])
            self.assertEqual(result["held_out_rows_analyzed"], 0)
            self.assertEqual(result["edit_sample_rows"], 2)
            self.assertEqual(result["near_duplicate_screen"]["cross_partition_high_similarity_pairs"], 1)
            self.assertEqual(result["near_duplicate_screen"]["cross_partition_high_similarity_exact_visible_text_pairs"], 1)
            self.assertNotIn("sealed.example", json.dumps(result))
            membership.write_text(membership.read_text() + "\n")
            with self.assertRaises(Phish360PilotError):
                audit_phish360_development(config, intake, cohort, membership,
                                           paths["legit"], paths["phish"])


if __name__ == "__main__":
    unittest.main()
