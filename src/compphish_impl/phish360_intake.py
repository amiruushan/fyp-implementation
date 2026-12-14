"""Hash-pinned, read-only Phish360 schema and CompPhish overlap audit.

No raw URL/HTML, row identifier, or attack outcome is written to the aggregate.
The author-provided class Parquet files contain no per-row source or date field.
"""

from __future__ import annotations

import csv
import hashlib
import json
import statistics
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

from .provenance import sha256_file


class Phish360IntakeError(ValueError):
    """A source file, schema, or declared invariant failed."""


def _digest(value: str) -> bytes:
    return hashlib.sha256(value.encode("utf-8")).digest()


def _host_and_registrable(url: str, extract) -> tuple[str, str]:
    try:
        host = (urlsplit(url.strip()).hostname or "").lower().rstrip(".")
    except ValueError:
        return "", ""
    if not host:
        return "", ""
    parts = extract(host)
    registrable = f"{parts.domain}.{parts.suffix}" if parts.domain and parts.suffix else host
    return host, registrable


def _poc_keys(matrix: Path, extract) -> tuple[set[bytes], set[bytes], set[bytes]]:
    urls, hosts, registrables = set(), set(), set()
    with matrix.open(newline="", encoding="utf-8") as stream:
        reader = csv.DictReader(stream)
        if "url" not in (reader.fieldnames or []):
            raise Phish360IntakeError("PoC matrix has no URL column")
        for row in reader:
            value = row["url"].strip()
            if value:
                urls.add(_digest(value))
                host, registrable = _host_and_registrable(value, extract)
                if host:
                    hosts.add(_digest(host))
                if registrable:
                    registrables.add(_digest(registrable))
    return urls, hosts, registrables


def audit_phish360(config_path: Path, legit_path: Path, phish_path: Path,
                   poc_matrix: Path) -> dict:
    """Read only published class files and return aggregate schema/overlap counts."""
    try:
        import pyarrow.parquet as pq
        import tldextract
    except ImportError as exc:
        raise Phish360IntakeError("Install the optional phish360 dependencies") from exc

    config = json.loads(config_path.read_text(encoding="utf-8"))
    if config.get("schema_version") != 1 or set(config.get("files", {})) != {"legit", "phish"}:
        raise Phish360IntakeError("Unexpected Phish360 intake configuration")
    inputs = {"legit": legit_path, "phish": phish_path}
    actual_hashes = {name: sha256_file(path) for name, path in inputs.items()}
    if any(actual_hashes[name] != config["files"][name]["sha256"] for name in inputs):
        raise Phish360IntakeError("Phish360 Parquet hash differs from the audited download")
    matrix_hash = sha256_file(poc_matrix)
    if matrix_hash != config.get("poc_matrix_sha256"):
        raise Phish360IntakeError("PoC matrix hash differs from the frozen source")

    extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)
    prior_urls, prior_hosts, prior_regs = _poc_keys(poc_matrix, extract)
    seen_urls, seen_html = {}, {}
    unique_hosts, unique_regs = set(), set()
    overlap = Counter()
    file_summaries = {}
    required = {"Class", "URL", "full_html", "FLD", "folder_name"}
    for name, path in inputs.items():
        parquet = pq.ParquetFile(path)
        metadata = parquet.metadata
        if metadata.num_rows != config["files"][name]["rows"]:
            raise Phish360IntakeError("Phish360 row count differs from the author count")
        columns = set(parquet.schema_arrow.names)
        if not required <= columns:
            raise Phish360IntakeError("Phish360 required columns are absent")
        counts, schemes = Counter(), Counter()
        labels = Counter()
        html_lengths = []
        fld_values, local_urls, local_html = set(), set(), set()
        for batch in parquet.iter_batches(batch_size=128, columns=sorted(required)):
            data = batch.to_pydict()
            for row in zip(*(data[column] for column in sorted(required))):
                item = dict(zip(sorted(required), row))
                counts["rows"] += 1
                label = item["Class"]
                labels[str(label)] += 1
                url = item["URL"]
                html = item["full_html"]
                if not isinstance(url, str) or not url.strip():
                    counts["missing_url"] += 1
                else:
                    url = url.strip()
                    try:
                        scheme = urlsplit(url).scheme.lower() or "missing"
                    except ValueError:
                        scheme = "invalid"
                    schemes[scheme] += 1
                    url_key = _digest(url)
                    counts["duplicate_literal_url_within_file"] += url_key in local_urls
                    overlap["cross_file_exact_url_duplicate_rows"] += (
                        url_key in seen_urls and seen_urls[url_key] != name)
                    overlap["exact_poc_url_overlap_rows"] += url_key in prior_urls
                    local_urls.add(url_key)
                    seen_urls[url_key] = name
                    host, reg = _host_and_registrable(url, extract)
                    if host:
                        key = _digest(host)
                        unique_hosts.add(key)
                        overlap["poc_hostname_overlap_rows"] += key in prior_hosts
                    if reg:
                        key = _digest(reg)
                        unique_regs.add(key)
                        overlap["poc_registrable_domain_overlap_rows"] += key in prior_regs
                if not isinstance(html, str) or not html:
                    counts["missing_html"] += 1
                else:
                    encoded = html.encode("utf-8")
                    html_lengths.append(len(encoded))
                    html_key = hashlib.sha256(encoded).digest()
                    counts["duplicate_exact_html_within_file"] += html_key in local_html
                    overlap["cross_file_exact_html_duplicate_rows"] += (
                        html_key in seen_html and seen_html[html_key] != name)
                    local_html.add(html_key)
                    seen_html[html_key] = name
                fld = item["FLD"]
                if not isinstance(fld, str) or not fld.strip():
                    counts["missing_fld"] += 1
                else:
                    fld_values.add(fld.strip().lower())
                if not isinstance(item["folder_name"], str) or not item["folder_name"].strip():
                    counts["missing_folder_name"] += 1
        if labels != Counter({name: metadata.num_rows}):
            raise Phish360IntakeError("Parquet class labels disagree with file identity")
        file_summaries[name] = {
            "bytes": path.stat().st_size, "sha256": actual_hashes[name],
            "rows": metadata.num_rows, "row_groups": metadata.num_row_groups,
            "column_count": metadata.num_columns,
            "column_names": sorted(columns), "labels": dict(labels),
            "scheme_counts": dict(sorted(schemes.items())),
            "missing_url": counts["missing_url"], "missing_html": counts["missing_html"],
            "missing_fld": counts["missing_fld"],
            "missing_folder_name": counts["missing_folder_name"],
            "duplicate_literal_url_within_file": counts["duplicate_literal_url_within_file"],
            "duplicate_exact_html_within_file": counts["duplicate_exact_html_within_file"],
            "unique_fld_values": len(fld_values),
            "html_bytes_median": statistics.median(html_lengths) if html_lengths else None,
            "html_bytes_max": max(html_lengths) if html_lengths else None,
            "date_column_present": any("date" in c.lower() or "time" in c.lower() for c in columns),
            "source_feed_column_present": any(c.lower() in {"source", "websource", "feed", "label_source"}
                                               for c in columns),
        }
    return {
        "schema_version": 1,
        "dataset": "Phish360 author-published class Parquet",
        "scope": "schema and cross-archive overlap intake only; no model or attack outcomes",
        "input_sha256": {"config": sha256_file(config_path), "poc_matrix": matrix_hash,
                         **actual_hashes},
        "files": file_summaries,
        "poc_unique_literal_urls": len(prior_urls),
        "poc_unique_hosts": len(prior_hosts),
        "poc_unique_registrable_domains": len(prior_regs),
        "phish360_unique_hosts": len(unique_hosts),
        "phish360_unique_registrable_domains": len(unique_regs),
        "overlap": {key: overlap[key] for key in [
            "cross_file_exact_url_duplicate_rows", "cross_file_exact_html_duplicate_rows",
            "exact_poc_url_overlap_rows", "poc_hostname_overlap_rows",
            "poc_registrable_domain_overlap_rows"]},
        "row_level_source_or_date_available": False,
        "model_scores_computed": False,
        "held_out_attack_outcomes_opened": False,
        "source_urls_requested": False,
        "archived_html_rendered": False,
    }
