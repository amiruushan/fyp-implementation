"""Independent source-feature check and inert development-only edit probe.

Raw URLs, HTML, row identifiers, and edited artifacts never enter the aggregate.
No archived URL is requested and no detector is loaded or scored.
"""

from __future__ import annotations

import csv
import hashlib
import importlib.metadata
import json
import math
import re
import zipfile
from collections import Counter, defaultdict
from pathlib import Path, PurePosixPath
from urllib.parse import parse_qs, urlparse, urlsplit, urlunsplit

from bs4 import BeautifulSoup
import openpyxl
import tldextract

from .provenance import sha256_file


class FeatureAuditError(ValueError):
    """A source, feature, or edit invariant failed."""


PINNED = {"beautifulsoup4": "4.13.4", "openpyxl": "3.1.5", "tldextract": "5.2.0"}
EDIT_NAMES = (
    "append_url_path_segment", "append_url_query_key",
    "append_inert_image", "replace_generic_title",
)


def _serial(value: object) -> str:
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value).strip()


def _mapping(path: Path) -> dict[str, tuple[str, str]]:
    book = openpyxl.load_workbook(path, read_only=True, data_only=True)
    try:
        rows = book[book.sheetnames[0]].iter_rows(values_only=True)
        header = tuple(str(value).strip() for value in next(rows)[:3])
        if header != ("serial_number", "url", "label"):
            raise FeatureAuditError("Unexpected mapping columns")
        result = {}
        for row in rows:
            serial, url, label = _serial(row[0]), str(row[1] or "").strip(), _serial(row[2])
            if not serial or not url or label not in {"0", "1"} or serial in result:
                raise FeatureAuditError("Invalid mapping row")
            result[serial] = (url, label)
        return result
    finally:
        book.close()


def _released(path: Path, expected_names: list[str]) -> dict[str, dict[str, object]]:
    book = openpyxl.load_workbook(path, read_only=True, data_only=True)
    try:
        rows = book[book.sheetnames[0]].iter_rows(values_only=True)
        header = [str(cell).strip() if cell is not None else "" for cell in next(rows)]
        if header[:3] != ["serial_number", "url", "label"] or any(name not in header for name in expected_names):
            raise FeatureAuditError("Unexpected released feature columns")
        positions = {name: header.index(name) for name in expected_names}
        result = {}
        for row in rows:
            serial = _serial(row[0])
            if serial in result:
                raise FeatureAuditError("Duplicate released feature serial")
            result[serial] = {"url": str(row[1] or "").strip(), "label": _serial(row[2]),
                              "features": {name: row[index] for name, index in positions.items()}}
        return result
    finally:
        book.close()


def _matrix(path: Path, feature_names: list[str]) -> dict[str, dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as stream:
        reader = csv.DictReader(stream)
        required = {"serial_number", "url", "label", "split", "group_id", "included_primary", "html_sha256", *feature_names}
        if not reader.fieldnames or not required <= set(reader.fieldnames):
            raise FeatureAuditError("Frozen matrix lacks required columns")
        result = {}
        for row in reader:
            serial = row["serial_number"]
            if serial in result:
                raise FeatureAuditError("Duplicate frozen matrix serial")
            result[serial] = row
        return result


def _soup(html: str) -> tuple[BeautifulSoup, int]:
    try:
        return BeautifulSoup(html, "html.parser"), 0
    except ValueError as error:
        # Preserve the frozen numeric-reference recovery rule. Only malformed
        # references recognized by this rule are repaired; other faults fail.
        repaired, decimal = re.subn(r"&#([0-9]+)(?=[A-Za-z])", r"&#\1;", html)
        repaired, hexa = re.subn(r"&#([xX][0-9A-Fa-f]+)(?=[G-Zg-z])", r"&#\1;", repaired)
        if not decimal + hexa:
            raise FeatureAuditError("Unrecognized HTML parser failure") from error
        return BeautifulSoup(repaired, "html.parser"), decimal + hexa


def extract_features(url: str, html: str, suffix_extractor: tldextract.TLDExtract) -> tuple[dict[str, int | float], int]:
    """Implement the frozen registry directly from URL and archived HTML."""
    parsed = urlparse(url)
    suffix = suffix_extractor(url)
    hostname = ".".join(part for part in (suffix.subdomain, suffix.domain, suffix.suffix) if part)
    soup, recoveries = _soup(html)
    title = soup.title.string.strip().lower() if soup.title and soup.title.string else ""
    frequencies = Counter(url)
    entropy = -sum((count / len(url)) * math.log2(count / len(url)) for count in frequencies.values()) if url else 0.0
    features = {
        "url_length": len(url),
        "no_of_slashes_inpath": parsed.path.count("/"),
        "num_query_params": len(parse_qs(parsed.query)),
        "numeric_proportion": sum(char.isdigit() for char in url) / len(url) if url else 0.0,
        "hostname_digit_ratio": sum(char in "0123456789" for char in hostname) / len(hostname) if hostname else 0.0,
        "url_entropy": entropy,
        "has_embedded_url": int(url.count("http://") + url.count("https://") > 1),
        "uses_https": int(parsed.scheme == "https"),
        "no_of_forms": len(soup.find_all("form")),
        "no_of_images": len(soup.find_all("img")),
        "has_missing_title": int(title in {"", "index", "home", "page"}),
        "has_inline_event_handlers": int(any(tag.get(attribute) for tag in soup.find_all(["a", "button"])
                                             for attribute in ("onclick", "onmouseover"))),
    }
    return features, recoveries


def _same_feature(actual: int | float, expected: object, tolerance: float) -> bool:
    try:
        expected_number = float(expected)
    except (TypeError, ValueError):
        return False
    return math.isfinite(expected_number) and abs(actual - expected_number) <= tolerance


def _selected(matrix: dict[str, dict[str, str]], per_label: int, seed: int) -> set[str]:
    chosen = set()
    groups = set()
    for label in ("0", "1"):
        candidates = sorted(
            (row for row in matrix.values() if row["split"] == "development" and row["included_primary"] == "1" and row["label"] == label),
            key=lambda row: hashlib.sha256(f"{seed}:{row['group_id']}:{row['serial_number']}".encode()).hexdigest(),
        )
        count = 0
        for row in candidates:
            if row["group_id"] in groups:
                continue
            chosen.add(row["serial_number"])
            groups.add(row["group_id"])
            count += 1
            if count == per_label:
                break
        if count != per_label:
            raise FeatureAuditError("Not enough distinct development groups for edit sample")
    return chosen


def _edit(name: str, url: str, html: str, baseline: dict[str, int | float]) -> tuple[str, str] | None:
    if name.startswith("append_url_"):
        parts = urlsplit(url)
        if parts.scheme not in {"http", "https"} or not parts.hostname or parts.username or parts.password:
            return None
        if name == "append_url_path_segment":
            new_path = parts.path + ("step4-audit/" if parts.path.endswith("/") else "/step4-audit/")
            changed = parts._replace(path=new_path)
        else:
            if "__step4_audit" in parse_qs(parts.query):
                return None
            changed = parts._replace(query=parts.query + ("&" if parts.query else "") + "__step4_audit=1")
        edited_url = urlunsplit(changed)
        check = urlsplit(edited_url)
        if check.scheme != parts.scheme or check.netloc != parts.netloc or check.hostname != parts.hostname:
            raise FeatureAuditError("URL edit changed scheme or authority")
        return edited_url, html
    soup, _ = _soup(html)
    if name == "append_inert_image":
        tag = soup.new_tag("img", alt="step4 audit",
                           src="data:image/gif;base64,R0lGODlhAQABAAD/ACwAAAAAAQABAAACAUwAOw==")
        target = soup.body or soup
        target.append(tag)
    elif name == "replace_generic_title":
        if baseline["has_missing_title"] != 1:
            return None
        if soup.title:
            soup.title.clear()
            soup.title.append("Step 4 audit")
        else:
            head = soup.head
            if head is None:
                head = soup.new_tag("head")
                if soup.html:
                    soup.html.insert(0, head)
                else:
                    soup.insert(0, head)
            title = soup.new_tag("title")
            title.string = "Step 4 audit"
            head.append(title)
    else:
        raise FeatureAuditError("Unknown edit")
    return url, str(soup)


def audit_features_and_edits(config_path: Path, raw_dir: Path, poc_manifest_dir: Path, poc_matrix_path: Path) -> dict:
    config = json.loads(config_path.read_text(encoding="utf-8"))
    if config != {
        "schema_version": 1, "dataset": "CompPhish v4", "registry_version": 1,
        "source_split": "development", "sample_per_label": 100,
        "sample_seed": 20261214, "numeric_tolerance": 1e-9, "edits": list(EDIT_NAMES),
    }:
        raise FeatureAuditError("Unsupported feature/edit audit configuration")
    versions = {name: importlib.metadata.version(name) for name in PINNED}
    if versions != PINNED:
        raise FeatureAuditError("Pinned parser dependency mismatch")
    registry_path = poc_manifest_dir / "compphish_v4_feature_registry.json"
    release_path = poc_manifest_dir / "compphish_v4_release.json"
    matrix_manifest_path = poc_manifest_dir / "compphish_v4_feature_matrix.json"
    registry = json.loads(registry_path.read_text(encoding="utf-8"))
    names = [feature["name"] for feature in registry["features"]]
    released_names = [feature["released_column"] for feature in registry["features"]]
    if registry["registry_version"] != 1 or len(names) != 12 or len(set(names)) != 12:
        raise FeatureAuditError("Unexpected frozen feature registry")
    release = json.loads(release_path.read_text(encoding="utf-8"))
    matrix_manifest = json.loads(matrix_manifest_path.read_text(encoding="utf-8"))
    expected_files = {item["filename"]: item for item in release["files"]}
    required = ["Mapping_File.xlsx", "All_HTML.zip", "All_Features_threshold90.xlsx"]
    source_hashes = {}
    for name in required:
        path = raw_dir / name
        digest = sha256_file(path)
        if digest != expected_files[name]["sha256"] or path.stat().st_size != expected_files[name]["size"]:
            raise FeatureAuditError("Raw input differs from pinned release")
        source_hashes[name] = digest
    if sha256_file(poc_matrix_path) != matrix_manifest["output_sha256"]:
        raise FeatureAuditError("Frozen feature matrix hash mismatch")
    if sha256_file(registry_path) != matrix_manifest["input_sha256"]["registry_json"]:
        raise FeatureAuditError("Frozen registry hash mismatch")

    mapping = _mapping(raw_dir / "Mapping_File.xlsx")
    released = _released(raw_dir / "All_Features_threshold90.xlsx", released_names)
    matrix = _matrix(poc_matrix_path, names)
    if not (set(mapping) == set(released) == set(matrix)):
        raise FeatureAuditError("Source, released table, and matrix serials differ")
    sample = _selected(matrix, config["sample_per_label"], config["sample_seed"])
    suffix_extractor = tldextract.TLDExtract(cache_dir=None, suffix_list_urls=(), fallback_to_snapshot=True,
                                             include_psl_private_domains=False)
    mismatches = Counter()
    released_mismatches = Counter()
    released_mismatches_by_split: dict[str, Counter[str]] = defaultdict(Counter)
    recoveries = Counter()
    source_checks = Counter()
    edits = {name: {"eligible": 0, "skipped": 0, "target_changed": 0,
                    "collateral_rows": 0, "changed_feature_counts": Counter(), "collateral_feature_counts": Counter()}
             for name in EDIT_NAMES}
    found = set()
    tolerance = config["numeric_tolerance"]
    with zipfile.ZipFile(raw_dir / "All_HTML.zip") as archive:
        for info in archive.infolist():
            if info.is_dir():
                continue
            member = PurePosixPath(info.filename)
            if member.parent != PurePosixPath("All_HTML") or member.suffix.lower() != ".txt" or ".." in member.parts:
                raise FeatureAuditError("Unsafe or unexpected HTML member")
            serial = member.stem
            if serial not in mapping or serial in found:
                raise FeatureAuditError("Missing or duplicate source serial")
            found.add(serial)
            payload = archive.read(info)  # ZIP CRC checked, no extraction.
            html = payload.decode("utf-8")
            url, label = mapping[serial]
            record = matrix[serial]
            published = released[serial]
            if (record["url"] != url or record["label"] != label or published["url"] != url
                    or published["label"] != label or record["html_sha256"] != hashlib.sha256(payload).hexdigest()):
                raise FeatureAuditError("Source linkage or HTML hash mismatch")
            source_checks["rows"] += 1
            values, repaired = extract_features(url, html, suffix_extractor)
            recoveries["documents"] += repaired > 0
            recoveries["references"] += repaired
            for feature in registry["features"]:
                name, released_name = feature["name"], feature["released_column"]
                value = values[name]
                if not math.isfinite(value) or (feature["type"] in {"integer", "boolean"} and not isinstance(value, int)):
                    raise FeatureAuditError("Feature type or finiteness violation")
                if feature["type"] == "boolean" and value not in {0, 1}:
                    raise FeatureAuditError("Boolean feature outside {0,1}")
                mismatches[name] += not _same_feature(value, record[name], tolerance)
                released_differs = not _same_feature(value, published["features"][released_name], tolerance)
                released_mismatches[name] += released_differs
                released_mismatches_by_split[record["split"]][name] += released_differs
            if serial not in sample:
                continue
            source_checks["sample_rows"] += 1
            for name in EDIT_NAMES:
                edit = _edit(name, url, html, values)
                if edit is None:
                    edits[name]["skipped"] += 1
                    continue
                edits[name]["eligible"] += 1
                edited_url, edited_html = edit
                changed, _ = extract_features(edited_url, edited_html, suffix_extractor)
                changed_features = {key for key in names if not _same_feature(changed[key], values[key], tolerance)}
                intended = {"append_url_path_segment": "no_of_slashes_inpath",
                            "append_url_query_key": "num_query_params",
                            "append_inert_image": "no_of_images",
                            "replace_generic_title": "has_missing_title"}[name]
                if intended not in changed_features:
                    raise FeatureAuditError(f"{name} failed to change {intended}; before={values[intended]} after={changed[intended]}")
                edits[name]["target_changed"] += 1
                edits[name]["changed_feature_counts"].update(changed_features)
                collateral = changed_features - {intended}
                edits[name]["collateral_rows"] += bool(collateral)
                edits[name]["collateral_feature_counts"].update(collateral)
    if found != set(mapping):
        raise FeatureAuditError("HTML archive lacks mapped records")
    if source_checks["sample_rows"] != config["sample_per_label"] * 2:
        raise FeatureAuditError("Development edit sample incomplete")
    summary = {
        "schema_version": 1,
        "dataset": "CompPhish v4",
        "scope": "source-feature verification on full archived release; edit feasibility on deterministic original-development sample only; no detector scores",
        "versions": versions,
        "source_sha256": source_hashes,
        "poc_input_sha256": {"registry": sha256_file(registry_path), "matrix_manifest": sha256_file(matrix_manifest_path),
                             "matrix": sha256_file(poc_matrix_path)},
        "source_rows": source_checks["rows"],
        "feature_cells_checked": source_checks["rows"] * len(names),
        "frozen_matrix_mismatches": dict(sorted(mismatches.items())),
        "released_column_mismatches": dict(sorted(released_mismatches.items())),
        "released_column_mismatches_by_split": {split: dict(sorted(counts.items()))
                                                 for split, counts in sorted(released_mismatches_by_split.items())},
        "html_numeric_reference_recovery": dict(recoveries),
        "edit_sample": {"split": "development", "rows": source_checks["sample_rows"],
                        "groups": len({matrix[serial]["group_id"] for serial in sample}),
                        "label_counts": dict(sorted(Counter(matrix[serial]["label"] for serial in sample).items())),
                        "seed": config["sample_seed"]},
        "edits": {name: {key: dict(sorted(value.items())) if isinstance(value, Counter) else value
                         for key, value in details.items()} for name, details in edits.items()},
        "feature_editability": {
            "directly_probed": ["no_of_slashes_inpath", "num_query_params", "no_of_images", "has_missing_title"],
            "observed_as_collateral": ["url_length", "numeric_proportion", "url_entropy"],
            "not_probed_requires_url_semantics": ["has_embedded_url"],
            "requires_host_or_tls_control": ["hostname_digit_ratio", "uses_https"],
            "requires_semantic_or_active_html_review": ["no_of_forms", "has_inline_event_handlers"],
        },
    }
    summary["audit_passed"] = not any(mismatches.values()) and all(
        details["eligible"] == details["target_changed"] for details in edits.values()
    )
    return summary
