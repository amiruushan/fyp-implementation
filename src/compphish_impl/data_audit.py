"""Read-only CompPhish v4 source, linkage, duplicate, and grouping audit.

The audit writes aggregate counts and hashes only. Archived HTML is parsed as
inert local bytes; URLs and raw page contents are never requested or exported.
"""

from __future__ import annotations

import csv
import hashlib
import importlib.metadata
import json
import math
import re
import statistics
import zipfile
from collections import Counter, defaultdict
from html.parser import HTMLParser
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit, urlunsplit

from .provenance import sha256_file


class AuditError(ValueError):
    """A source or frozen-manifest invariant failed."""


def _serial(value: object) -> str:
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value).strip()


def _label(value: object) -> str:
    result = _serial(value)
    if result not in {"0", "1"}:
        raise AuditError("A source row has a label outside {0, 1}")
    return result


def _workbook_rows(path: Path):
    import openpyxl

    book = openpyxl.load_workbook(path, read_only=True, data_only=True)
    try:
        sheet = book[book.sheetnames[0]]
        iterator = sheet.iter_rows(values_only=True)
        header = tuple(str(value).strip() if value is not None else "" for value in next(iterator))
        yield header
        yield from iterator
    finally:
        book.close()


def _csv_rows(path: Path) -> tuple[list[str], dict[str, dict[str, str]]]:
    with path.open(newline="", encoding="utf-8") as stream:
        reader = csv.DictReader(stream)
        if not reader.fieldnames or "serial_number" not in reader.fieldnames:
            raise AuditError(f"Invalid serial manifest: {path.name}")
        rows: dict[str, dict[str, str]] = {}
        for row in reader:
            serial = row["serial_number"]
            if serial in rows:
                raise AuditError(f"Duplicate serial in {path.name}")
            rows[serial] = row
        return reader.fieldnames, rows


def _canonical_url(raw: str) -> str:
    value = raw.strip()
    if not value:
        return ""
    parts = urlsplit(value if "://" in value else "//" + value)
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        return ""
    try:
        port = parts.port
    except ValueError as exc:
        raise AuditError("Source URL has an invalid port") from exc
    netloc = host
    scheme = parts.scheme.lower()
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc += f":{port}"
    return urlunsplit((scheme, netloc, parts.path or "/", parts.query, ""))


def _hash_key(prefix: str, value: str) -> str:
    return prefix + hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()


def _nearest_rank(values: list[int], fraction: float) -> int:
    ordered = sorted(values)
    return ordered[max(0, min(len(ordered) - 1, math.ceil(len(ordered) * fraction) - 1))]


class _Template(HTMLParser):
    """Recreate the frozen group rule from tags, stable attributes and text."""

    STABLE = frozenset({"class", "id", "role", "type", "name", "rel", "method", "aria-label", "itemprop"})

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.events: list[str] = []
        self.skip: list[str] = []

    def _attributes(self, attributes: list[tuple[str, str | None]]) -> str:
        entries = []
        for key, raw in attributes:
            key = key.lower()
            value = " ".join((raw or "").split()).casefold()
            if key in self.STABLE and value:
                value = re.sub(r"\d+", "#", value)
                if key == "class":
                    value = " ".join(sorted(value.split()))
                entries.append(f"{key}={value}")
            else:
                entries.append(key)
        return ",".join(sorted(entries))

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        if tag in {"script", "style"}:
            self.skip.append(tag)
        self.events.append(f"S:{tag}[{self._attributes(attrs)}]")

    def handle_endtag(self, tag):
        tag = tag.lower()
        self.events.append(f"E:{tag}")
        if self.skip and self.skip[-1] == tag:
            self.skip.pop()

    def handle_startendtag(self, tag, attrs):
        tag = tag.lower()
        self.events.extend((f"S:{tag}[{self._attributes(attrs)}]", f"E:{tag}"))

    def handle_decl(self, decl):
        self.events.append(f"D:{decl.lower()}")

    def handle_data(self, data):
        if not self.skip:
            value = " ".join(data.split()).casefold()
            if value:
                self.events.append(f"T:{value}")

    def digest(self) -> str:
        return hashlib.sha256("\n".join(self.events).encode("utf-8")).hexdigest()


class _Components:
    def __init__(self, ids: set[str]):
        self.parent = {item: item for item in ids}

    def root(self, item: str) -> str:
        while self.parent[item] != item:
            self.parent[item] = self.parent[self.parent[item]]
            item = self.parent[item]
        return item

    def join(self, a: str, b: str) -> None:
        self.parent[self.root(a)] = self.root(b)


def audit_data(config_path: Path, raw_dir: Path, poc_manifest_dir: Path) -> dict:
    import tldextract

    versions = {
        "openpyxl": importlib.metadata.version("openpyxl"),
        "tldextract": importlib.metadata.version("tldextract"),
    }
    if versions != {"openpyxl": "3.1.5", "tldextract": "5.2.0"}:
        raise AuditError("Data audit requires pinned openpyxl 3.1.5 and tldextract 5.2.0")

    config = json.loads(config_path.read_text(encoding="utf-8"))
    required_config = {
        "schema_version": 1,
        "dataset": "CompPhish",
        "dataset_version": 4,
        "dataset_doi": "10.17632/fmbs4kp9wz.4",
        "group_rule": "poc_v1_registrable_domain_or_normalized_html_template",
        "duplicate_rule": "exact_url_html_sha256_label",
    }
    if config != required_config:
        raise AuditError("Unsupported data audit configuration")
    release_path = poc_manifest_dir / "compphish_v4_release.json"
    expected_path = poc_manifest_dir / "compphish_v4_audit.json"
    group_path = poc_manifest_dir / "compphish_v4_groups.csv"
    split_path = poc_manifest_dir / "compphish_v4_splits.csv"
    random_split_path = poc_manifest_dir / "compphish_v4_random_cue_splits.csv"
    split_stats_path = poc_manifest_dir / "compphish_v4_split_stats.json"
    random_stats_path = poc_manifest_dir / "compphish_v4_random_cue_split_stats.json"
    source_paths = (release_path, expected_path, group_path, split_path, random_split_path, split_stats_path, random_stats_path)
    release = json.loads(release_path.read_text(encoding="utf-8"))
    if (release["dataset"], release["version"], release["doi"], release["license"]) != ("CompPhish", 4, config["dataset_doi"], "CC BY 4.0"):
        raise AuditError("Release manifest does not describe CompPhish v4")
    expected = json.loads(expected_path.read_text(encoding="utf-8"))
    split_stats = json.loads(split_stats_path.read_text(encoding="utf-8"))
    random_stats = json.loads(random_stats_path.read_text(encoding="utf-8"))
    required_files = {
        "All_Features_threshold90.xlsx", "All_HTML.zip", "Data_Dictionary.xlsx",
        "feature extractor.zip", "Mapping_File.xlsx", "Readme.docx", "requirements.txt",
    }
    declared = {item["filename"]: item for item in release["files"]}
    if not required_files <= set(declared):
        raise AuditError("Release manifest lacks a required analysis file")
    file_checks = {}
    for name in sorted(required_files):
        path = raw_dir / name
        actual_hash = sha256_file(path)
        info = declared[name]
        valid = actual_hash == info["sha256"] and path.stat().st_size == info["size"]
        file_checks[name] = {"size": path.stat().st_size, "sha256": actual_hash, "matches_release": valid}
    if not all(item["matches_release"] for item in file_checks.values()):
        raise AuditError("A required raw file does not match its release manifest")

    mapping_rows = _workbook_rows(raw_dir / "Mapping_File.xlsx")
    mapping_header = next(mapping_rows)
    if mapping_header[:3] != ("serial_number", "url", "label"):
        raise AuditError("Unexpected mapping workbook header")
    mapping: dict[str, tuple[str, str]] = {}
    for row in mapping_rows:
        serial, url, label = _serial(row[0]), str(row[1] or "").strip(), _label(row[2])
        if serial in mapping or not serial or not url:
            raise AuditError("Duplicate, empty, or malformed mapping identifier")
        mapping[serial] = (url, label)
    exact_url_counts = Counter(url for url, _ in mapping.values())
    canonical_url_counts = Counter(_canonical_url(url) for url, _ in mapping.values())

    feature_rows = _workbook_rows(raw_dir / "All_Features_threshold90.xlsx")
    feature_header = next(feature_rows)
    if feature_header[:3] != ("serial_number", "url", "label"):
        raise AuditError("Unexpected feature workbook identifiers")
    feature_ids: set[str] = set()
    feature_url_mismatches = feature_label_mismatches = missing_feature_cells = 0
    for row in feature_rows:
        serial = _serial(row[0])
        if serial in feature_ids:
            raise AuditError("Duplicate feature serial")
        feature_ids.add(serial)
        if serial not in mapping:
            raise AuditError("Feature row has no mapping row")
        feature_url_mismatches += str(row[1] or "").strip() != mapping[serial][0]
        feature_label_mismatches += _label(row[2]) != mapping[serial][1]
        missing_feature_cells += sum(value is None or str(value).strip() == "" for value in row[3:len(feature_header)])
    if feature_ids != set(mapping):
        raise AuditError("Mapping and feature serial sets differ")
    metadata_columns = {name.casefold() for name in (*mapping_header, *feature_header)}
    source_fields = {"source", "collection_source", "source_name", "data_source"}
    timestamp_fields = {"timestamp", "collected_at", "collection_date", "collection_time", "first_seen"}

    dictionary_rows = _workbook_rows(raw_dir / "Data_Dictionary.xlsx")
    dictionary_header = next(dictionary_rows)
    dictionary_ids = set()
    dictionary_names = set()
    for row in dictionary_rows:
        feature_id = str(row[0] or "").strip()
        digits = feature_id[1:].translate(str.maketrans("₀₁₂₃₄₅₆₇₈₉", "0123456789")) if feature_id.startswith("F") else ""
        if digits.isdigit():
            dictionary_ids.add(f"F{int(digits)}")
            dictionary_names.add(str(row[1] or "").strip().casefold())
    dictionary_match = dictionary_ids == {f"F{i}" for i in range(1, 71)} and dictionary_names == {name.casefold() for name in feature_header[3:]}

    extractor = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True, cache_dir=None)
    domains: dict[str, str] = {}
    malformed_urls = 0
    for serial, (url, _) in mapping.items():
        canonical = _canonical_url(url)
        if not canonical:
            malformed_urls += 1
            domains[serial] = "UNPARSEABLE:" + serial
            continue
        host = urlsplit(canonical).hostname or ""
        suffix = extractor(host)
        domains[serial] = (f"{suffix.domain}.{suffix.suffix}".lower() if suffix.domain and suffix.suffix else "HOST:" + host.lower())

    html_hashes: dict[str, str] = {}
    templates: dict[str, str] = {}
    unsafe_members = 0
    with zipfile.ZipFile(raw_dir / "All_HTML.zip") as archive:
        files = [entry for entry in archive.infolist() if not entry.is_dir()]
        for entry in files:
            member = PurePosixPath(entry.filename)
            if member.is_absolute() or ".." in member.parts or member.parent != PurePosixPath("All_HTML") or member.suffix.lower() != ".txt":
                unsafe_members += 1
                continue
            serial = member.stem
            if serial in html_hashes:
                raise AuditError("Duplicate HTML serial stem")
            payload = archive.read(entry)  # verifies per-member CRC without extracting
            html_hashes[serial] = hashlib.sha256(payload).hexdigest()
            parser = _Template()
            parser.feed(payload.decode("utf-8", "replace"))
            templates[serial] = parser.digest()
    if unsafe_members or set(html_hashes) != set(mapping):
        raise AuditError("Unsafe, missing, or extra HTML archive members")

    _, saved_groups = _csv_rows(group_path)
    _, saved_splits = _csv_rows(split_path)
    _, saved_random = _csv_rows(random_split_path)
    if set(saved_groups) != set(mapping) or set(saved_splits) != set(mapping):
        raise AuditError("Original group or split manifest lacks source rows")
    components = _Components(set(mapping))
    first_domain: dict[str, str] = {}
    first_template: dict[str, str] = {}
    group_key_mismatches = 0
    for serial in sorted(mapping):
        domain = domains[serial]
        template = templates[serial]
        if domain in first_domain:
            components.join(serial, first_domain[domain])
        else:
            first_domain[domain] = serial
        if template in first_template:
            components.join(serial, first_template[template])
        else:
            first_template[template] = serial
        record = saved_groups[serial]
        group_key_mismatches += (
            record["domain_group_id"] != _hash_key("d-", domain)
            or record["template_group_id"] != _hash_key("t-", template)
            or record["label"] != mapping[serial][1]
        )
    members: dict[str, list[str]] = defaultdict(list)
    for serial in mapping:
        members[components.root(serial)].append(serial)
    recomputed_groups = {
        serial: "g-" + hashlib.sha256("\n".join(sorted(group_members)).encode()).hexdigest()[:16]
        for group_members in members.values() for serial in group_members
    }
    group_id_mismatches = sum(saved_groups[serial]["group_id"] != recomputed_groups[serial] for serial in mapping)
    component_labels = {
        root: {mapping[serial][1] for serial in group_members}
        for root, group_members in members.items()
    }
    domain_labels: dict[str, set[str]] = defaultdict(set)
    for serial, domain in domains.items():
        domain_labels[domain].add(mapping[serial][1])
    group_sizes = [len(group_members) for group_members in members.values()]

    exact_triples: dict[tuple[str, str, str], list[str]] = defaultdict(list)
    html_labels: dict[str, set[str]] = defaultdict(set)
    html_sizes: Counter[str] = Counter()
    for serial, (url, label) in mapping.items():
        digest = html_hashes[serial]
        exact_triples[(url, digest, label)].append(serial)
        html_labels[digest].add(label)
        html_sizes[digest] += 1
    canonical = {}
    for rows in exact_triples.values():
        first = min(rows, key=lambda item: (int(item) if item.isdigit() else 10**30, item))
        canonical.update({serial: first for serial in rows})
    included = {serial for serial in mapping if canonical[serial] == serial}
    mixed_html = {digest for digest, labels in html_labels.items() if len(labels) > 1}

    split_assignment: dict[str, str] = {}
    split_counts: dict[str, Counter[str]] = defaultdict(Counter)
    split_groups: dict[str, set[str]] = defaultdict(set)
    split_mismatches = 0
    for serial, row in saved_splits.items():
        group = recomputed_groups[serial]
        split = row["split"]
        if split not in {"train", "development", "method_validation", "final"}:
            raise AuditError("Original split has an invalid partition")
        if group in split_assignment and split_assignment[group] != split:
            raise AuditError("A connected group crosses original partitions")
        split_assignment[group] = split
        split_groups[split].add(group)
        if serial in included:
            split_counts[split][mapping[serial][1]] += 1
        split_mismatches += (
            row["group_id"] != group
            or row["label"] != mapping[serial][1]
            or row["canonical_serial"] != canonical[serial]
            or row["included_primary"] != ("1" if serial in included else "0")
            or row["mixed_label_exact_html"] != ("1" if html_hashes[serial] in mixed_html else "0")
        )
    if set(saved_random) != included:
        raise AuditError("Newer split does not cover exactly the retained rows")
    new_assignment: dict[str, str] = {}
    new_counts: dict[str, Counter[str]] = defaultdict(Counter)
    new_groups: dict[str, set[str]] = defaultdict(set)
    random_mismatches = 0
    new_test_original_train_violations = 0
    for serial, row in saved_random.items():
        group = recomputed_groups[serial]
        split = row["new_split"]
        if split not in {"train", "development", "test"}:
            raise AuditError("Newer split has an invalid partition")
        if group in new_assignment and new_assignment[group] != split:
            raise AuditError("A connected group crosses newer partitions")
        new_assignment[group] = split
        new_groups[split].add(group)
        new_counts[split][mapping[serial][1]] += 1
        random_mismatches += row["group_id"] != group or row["label"] != mapping[serial][1]
        if split == "test" and split_assignment[group] != "train":
            new_test_original_train_violations += 1

    summary = {
        "schema_version": 1,
        "dataset": "CompPhish v4",
        "dataset_doi": config["dataset_doi"],
        "license": release["license"],
        "parser_versions": versions,
        "source_files": file_checks,
        "source_manifest_sha256": {path.name: sha256_file(path) for path in source_paths},
        "mapping": {
            "rows": len(mapping),
            "labels": dict(sorted(Counter(label for _, label in mapping.values()).items())),
            "malformed_urls": malformed_urls,
            "exact_duplicate_url_rows": sum(count - 1 for count in exact_url_counts.values() if count > 1),
            "normalized_duplicate_url_rows": sum(count - 1 for count in canonical_url_counts.values() if count > 1),
            "row_source_field_present": bool(metadata_columns & source_fields),
            "row_timestamp_field_present": bool(metadata_columns & timestamp_fields),
        },
        "feature_table": {"rows": len(feature_ids), "feature_columns": len(feature_header) - 3, "url_mismatches": feature_url_mismatches, "label_mismatches": feature_label_mismatches, "missing_feature_cells": missing_feature_cells},
        "dictionary": {"feature_id_and_name_match": dictionary_match, "feature_ids": len(dictionary_ids), "header_columns": len(dictionary_header)},
        "html_archive": {"members": len(html_hashes), "distinct_exact_contents": len(html_sizes), "duplicate_content_rows": len(mapping) - len(html_sizes), "mixed_label_exact_html_groups": len(mixed_html), "mixed_label_exact_html_rows": sum(html_sizes[digest] for digest in mixed_html), "unsafe_members": unsafe_members},
        "duplicates": {"exact_url_html_label_excluded": len(mapping) - len(included), "retained_rows": len(included)},
        "grouping": {
            "connected_groups": len(members),
            "domain_keys": len(first_domain),
            "template_keys": len(first_template),
            "mixed_label_domain_keys": sum(len(labels) > 1 for labels in domain_labels.values()),
            "mixed_label_connected_groups": sum(len(labels) > 1 for labels in component_labels.values()),
            "max_group_rows": max(group_sizes),
            "median_group_rows": statistics.median(group_sizes),
            "p95_group_rows": _nearest_rank(group_sizes, 0.95),
            "p99_group_rows": _nearest_rank(group_sizes, 0.99),
            "groups_over_100_rows": sum(count > 100 for count in group_sizes),
            "domain_or_template_key_mismatches": group_key_mismatches,
            "connected_group_id_mismatches": group_id_mismatches,
        },
        "original_splits": {name: {"rows": sum(counts.values()), "groups": len(split_groups[name]), "phishing": counts["1"], "benign": counts["0"]} for name, counts in sorted(split_counts.items())},
        "original_split_row_mismatches": split_mismatches,
        "newer_splits": {name: {"rows": sum(counts.values()), "groups": len(new_groups[name]), "phishing": counts["1"], "benign": counts["0"]} for name, counts in sorted(new_counts.items())},
        "newer_split_row_mismatches": random_mismatches,
        "newer_test_rows_not_in_original_train": new_test_original_train_violations,
    }
    comparison = {
        "mapping_rows": summary["mapping"]["rows"] == expected["mapping"]["rows"],
        "mapping_labels": summary["mapping"]["labels"] == expected["mapping"]["labels"],
        "feature_columns": summary["feature_table"]["feature_columns"] == expected["features"]["feature_columns_excluding_serial_url_label"],
        "html_members": summary["html_archive"]["members"] == expected["html_archive"]["text_html_member_count"],
        "connected_groups": summary["grouping"]["connected_groups"] == expected["grouping"]["group_count_connected_domain_or_template"],
        "exact_html_groups": summary["html_archive"]["mixed_label_exact_html_groups"] == expected["html_archive"]["exact_content_groups_with_mixed_labels"],
        "mixed_html_rows": summary["html_archive"]["mixed_label_exact_html_rows"] == expected["html_archive"]["rows_in_mixed_label_exact_content_groups"],
        "max_group_rows": summary["grouping"]["max_group_rows"] == expected["grouping"]["group_size_max"],
        "excluded_exact_duplicates": summary["duplicates"]["exact_url_html_label_excluded"] == split_stats["exact_duplicate_rows_excluded_from_primary"],
        "original_split_counts": all(
            summary["original_splits"][name]["rows"] == details["primary_rows"]
            and summary["original_splits"][name]["groups"] == details["group_count"]
            and summary["original_splits"][name]["phishing"] == details["phishing"]
            and summary["original_splits"][name]["benign"] == details["legitimate"]
            for name, details in split_stats["splits"].items()
        ),
        "newer_split_counts": all(
            summary["newer_splits"][name]["rows"] == details["rows"]
            and summary["newer_splits"][name]["groups"] == details["groups"]
            and summary["newer_splits"][name]["phishing"] == details["phishing"]
            and summary["newer_splits"][name]["benign"] == details["legitimate"]
            for name, details in random_stats["splits"].items()
        ),
    }
    summary["poc_aggregate_comparison"] = comparison
    failure_values = (
        feature_url_mismatches, feature_label_mismatches, missing_feature_cells,
        group_key_mismatches, group_id_mismatches, split_mismatches,
        random_mismatches, new_test_original_train_violations,
    )
    summary["audit_passed"] = dictionary_match and not any(failure_values) and all(comparison.values())
    return summary
