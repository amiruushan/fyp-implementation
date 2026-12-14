"""The external cohort intake rejects unsafe paths and class/source mismatch."""

import json
import tempfile
import unittest
from pathlib import Path

from compphish_impl.cohort_intake import (
    CohortIntakeError, _member_safety, audit_lnu_snippet, summarize_rows,
)


class CohortIntakeTests(unittest.TestCase):
    def test_summary_detects_scheme_shortcut_without_disclosing_source(self):
        rows = {
            "alexa_top": [{"URL": "example.org", "HTML": "<html>benign</html>",
                           "label": "ben", "websource": "alexa_top", "date": 1554500000.0,
                           "status_code": 200, "submitted": "x"}],
            "phishTank": [{"URL": "https://attack.example/path", "HTML": "<html>phish</html>",
                           "label": "mal", "websource": "phishTank", "date": 1554600000.0,
                           "status_code": 200, "submitted": "x"}],
        }
        result = summarize_rows(rows)
        self.assertEqual(result["missing_scheme_benign"], 1)
        self.assertEqual(result["missing_scheme_phishing"], 0)
        self.assertTrue(result["class_source_separated"])
        self.assertNotIn("attack.example", json.dumps(result))
        self.assertNotIn("<html>", json.dumps(result))

    def test_rejects_archive_traversal_and_wrong_source_label(self):
        with self.assertRaises(CohortIntakeError):
            _member_safety(["snippet/../outside.json"])
        row = {"URL": "example.org", "HTML": "<html></html>", "label": "mal",
               "websource": "alexa_top", "date": 1554500000.0,
               "status_code": 200, "submitted": "x"}
        with self.assertRaises(CohortIntakeError):
            summarize_rows({"alexa_top": [row]})

    def test_hash_mismatch_stops_before_archive_read(self):
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "bad.zip"
            checksum = Path(directory) / "sha256"
            archive.write_bytes(b"not a zip")
            checksum.write_text("0" * 64)
            with self.assertRaises(CohortIntakeError):
                audit_lnu_snippet(archive, checksum)


if __name__ == "__main__":
    unittest.main()
