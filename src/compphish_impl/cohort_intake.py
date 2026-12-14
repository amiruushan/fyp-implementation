"""Read-only schema audit of the public LNU-Phish snippet.

Only fixed JSON members are read as data. URLs and HTML never enter the public
aggregate, no archived page is rendered, and no stored URL is requested.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import statistics
import subprocess
import zipfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit

from .provenance import sha256_file


class CohortIntakeError(ValueError):
    """A public archive or source-schema invariant failed."""


JSON_MEMBERS = {
    "snippet/legit/alexa_bottom/alexa_bottom.json": ("ben", "alexa_bottom"),
    "snippet/legit/alexa_medium/alexa_medium.json": ("ben", "alexa_medium"),
    "snippet/legit/alexa_top/alexa_top.json": ("ben", "alexa_top"),
    "snippet/phishing/openPhish/openPhish.json": ("mal", "openPhish"),
    "snippet/phishing/phishTank/phishTank.json": ("mal", "phishTank"),
}
REQUIRED_FIELDS = {"HTML", "URL", "date", "label", "websource", "status_code", "submitted"}


def _member_safety(names: list[str]) -> None:
    for name in names:
        path = PurePosixPath(name)
        if (path.is_absolute() or ".." in path.parts or "\\" in name
                or not name.startswith("snippet/") or len(name) > 250):
            raise CohortIntakeError("Unsafe or unexpected archive member path")
    if not set(JSON_MEMBERS) <= set(names):
        raise CohortIntakeError("One or more fixed source JSON members are missing")


def summarize_rows(rows_by_source: dict[str, list[dict]]) -> dict:
    by_label = Counter()
    by_source = Counter()
    labels_by_source = defaultdict(set)
    scheme_by_label = Counter()
    dates = []
    html_sizes = []
    statuses = Counter()
    url_hashes = set()
    duplicate_urls = 0
    for source, rows in rows_by_source.items():
        expected_label = "ben" if source.startswith("alexa_") else "mal"
        for row in rows:
            if not isinstance(row, dict) or not REQUIRED_FIELDS <= row.keys():
                raise CohortIntakeError("LNU source row is not a complete object")
            if (row["label"] != expected_label or row["websource"] != source
                    or not isinstance(row["URL"], str) or not row["URL"]
                    or not isinstance(row["HTML"], str) or not row["HTML"]
                    or not isinstance(row["date"], (int, float))
                    or not math.isfinite(row["date"])):
                raise CohortIntakeError("Source, label, URL, HTML, or capture date disagrees")
            by_label[expected_label] += 1
            by_source[source] += 1
            labels_by_source[source].add(row["label"])
            scheme = urlsplit(row["URL"]).scheme.lower() or "missing"
            scheme_by_label[f"{expected_label}:{scheme}"] += 1
            dates.append(float(row["date"]))
            html_sizes.append(len(row["HTML"].encode("utf-8")))
            statuses[str(row["status_code"])] += 1
            digest = hashlib.sha256(row["URL"].strip().encode("utf-8")).digest()
            duplicate_urls += digest in url_hashes
            url_hashes.add(digest)
    if not dates:
        raise CohortIntakeError("No rows found in snippet")
    return {
        "records": len(dates), "class_counts": dict(sorted(by_label.items())),
        "source_counts": dict(sorted(by_source.items())),
        "scheme_by_class": dict(sorted(scheme_by_label.items())),
        "missing_scheme_benign": scheme_by_label["ben:missing"],
        "missing_scheme_phishing": scheme_by_label["mal:missing"],
        "class_source_separated": all(len(labels) == 1 for labels in labels_by_source.values())
                                  and len({source for source, labels in labels_by_source.items() if "ben" in labels}
                                          & {source for source, labels in labels_by_source.items() if "mal" in labels}) == 0,
        "capture_date_utc_min": datetime.fromtimestamp(min(dates), timezone.utc).date().isoformat(),
        "capture_date_utc_max": datetime.fromtimestamp(max(dates), timezone.utc).date().isoformat(),
        "html_bytes_median": statistics.median(html_sizes),
        "html_bytes_max": max(html_sizes),
        "empty_html_count": 0, "duplicate_literal_url_count": duplicate_urls,
        "status_code_counts": dict(sorted(statuses.items())),
    }


def audit_lnu_snippet(archive_path: Path, checksum_path: Path) -> dict:
    expected = checksum_path.read_text(encoding="ascii").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise CohortIntakeError("Published checksum text is malformed")
    actual = sha256_file(archive_path)
    if actual != expected:
        raise CohortIntakeError("Archive hash differs from the author's checksum")
    with zipfile.ZipFile(archive_path) as archive:
        infos = archive.infolist()
        names = [item.filename for item in infos]
        _member_safety(names)
        encrypted = sum(bool(item.flag_bits & 1) for item in infos if not item.is_dir())
        methods = Counter(str(item.compress_type) for item in infos if not item.is_dir())
    rows_by_source = {}
    for member, (_, source) in JSON_MEMBERS.items():
        result = subprocess.run(
            ["bsdtar", "--passphrase", "dsail", "-xOf", str(archive_path), member],
            capture_output=True, check=False,
        )
        if result.returncode:
            raise CohortIntakeError("bsdtar could not read a fixed JSON member")
        rows = json.loads(result.stdout)
        if not isinstance(rows, list):
            raise CohortIntakeError("Source JSON root must be a list")
        rows_by_source[source] = rows
    summary = summarize_rows(rows_by_source)
    return {
        "schema_version": 1, "cohort": "LNU-Phish public full-snippet",
        "scope": "author-hashed schema feasibility sample only; no model fitting or evaluation",
        "archive_sha256": actual, "published_checksum_sha256": expected,
        "archive_members": len(names), "encrypted_regular_members": encrypted,
        "compression_method_counts": dict(sorted(methods.items())),
        "source_json_members_read": len(JSON_MEMBERS),
        "author_page_claimed_snippet_rows": 100,
        "row_count_matches_author_page": summary["records"] == 100,
        **summary,
        "full_cohort_observed": False,
        "model_scores_computed": False,
        "held_out_outcomes_opened": False,
        "source_urls_requested": False,
        "archived_html_rendered": False,
    }
