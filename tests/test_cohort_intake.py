"""The external cohort intake rejects unsafe paths and class/source mismatch."""

import json
import stat
import tempfile
import unittest
import zipfile
from pathlib import Path

from compphish_impl.cohort_intake import (
    CohortIntakeError, _full_directory_summary, _member_safety,
    audit_lnu_snippet, preflight_lnu_full_archive, summarize_rows,
)


class CohortIntakeTests(unittest.TestCase):
    def test_full_archive_directory_preflight_is_metadata_only(self):
        members = [
            zipfile.ZipInfo(f"release/{kind}/{source}/{source}.json")
            for kind, source in [
                ("legit", "alexa_bottom"), ("legit", "alexa_medium"),
                ("legit", "alexa_top"), ("phishing", "openPhish"),
                ("phishing", "phishTank"),
            ]
        ]
        result = _full_directory_summary(members)
        self.assertEqual(result["source_json_members_detected"], 5)
        self.assertEqual(result["regular_members"], 5)
        self.assertNotIn("release/", json.dumps(result))

    def test_full_archive_rejects_unsafe_or_unexpected_members(self):
        members = [
            zipfile.ZipInfo(f"release/{kind}/{source}/{source}.json")
            for kind, source in [
                ("legit", "alexa_bottom"), ("legit", "alexa_medium"),
                ("legit", "alexa_top"), ("phishing", "openPhish"),
                ("phishing", "phishTank"),
            ]
        ]
        for bad in ["../outside.json", "release/screenshots/page.png",
                    "release/legit/alexa_top/alexa_top.json"]:
            with self.subTest(bad=bad), self.assertRaises(CohortIntakeError):
                _full_directory_summary(members + [zipfile.ZipInfo(bad)])
        link = zipfile.ZipInfo("release/shortcut")
        link.create_system = 3
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        with self.assertRaises(CohortIntakeError):
            _full_directory_summary(members + [link])

    def test_full_archive_rejects_checksum_other_than_pinned_author_value(self):
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "unopened.zip"
            checksum = Path(directory) / "sha256"
            checksum.write_text("0" * 64)
            with self.assertRaises(CohortIntakeError):
                preflight_lnu_full_archive(archive, checksum)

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
