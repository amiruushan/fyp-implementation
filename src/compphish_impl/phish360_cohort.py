"""Build a hash-pinned Phish360 cohort without opening detector outcomes.

The row manifest is private. Only aggregate counts and file hashes may be
committed; this stage does not train models or run attacks.
"""

from __future__ import annotations

import hashlib
import json
import zipfile
from collections import Counter, defaultdict
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit

from .data_audit import _Components, _Template, _canonical_url
from .phish360_intake import _host_and_registrable, _poc_keys
from .provenance import sha256_file


class Phish360CohortError(ValueError):
    """The archive or cohort rules did not match the declared protocol."""


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _template(value: str) -> str:
    parser = _Template()
    parser.feed(value)
    return parser.digest()


def _poc_templates(archive_path: Path) -> set[str]:
    templates: set[str] = set()
    with zipfile.ZipFile(archive_path) as archive:
        for member in archive.infolist():
            if member.is_dir():
                continue
            name = PurePosixPath(member.filename)
            if (name.is_absolute() or ".." in name.parts
                    or name.parent != PurePosixPath("All_HTML")
                    or name.suffix.lower() != ".txt"):
                raise Phish360CohortError("Unexpected CompPhish HTML archive member")
            templates.add(_template(archive.read(member).decode("utf-8", "replace")))
    return templates


def build_phish360_cohort(config_path: Path, intake_config_path: Path,
                          legit_path: Path, phish_path: Path,
                          poc_matrix: Path, poc_html_zip: Path) -> tuple[dict, list[dict]]:
    """Return a public aggregate and private row membership records."""
    try:
        import pyarrow.parquet as pq
        import tldextract
    except ImportError as exc:
        raise Phish360CohortError("Install the optional phish360 dependencies") from exc

    config = json.loads(config_path.read_text(encoding="utf-8"))
    intake = json.loads(intake_config_path.read_text(encoding="utf-8"))
    expected = {"schema_version": 1,
                "group_rule": "registrable_domain_or_normalized_html_template_v1",
                "exclusion_rule": "whole_component_if_compPhish_domain_or_template_overlap_or_conflicting_exact_content_or_invalid_url",
                "split_thresholds": {"train": 0.6, "development": 0.8}}
    if any(config.get(key) != value for key, value in expected.items()):
        raise Phish360CohortError("Cohort protocol differs from frozen v1 rules")
    if config.get("intake_config") != "configs/phish360_intake_v1.json":
        raise Phish360CohortError("Unexpected intake configuration reference")
    if not isinstance(config.get("split_seed"), str) or not config["split_seed"]:
        raise Phish360CohortError("Missing split seed")
    if intake.get("schema_version") != 1 or set(intake.get("files", {})) != {"legit", "phish"}:
        raise Phish360CohortError("Invalid intake configuration")
    paths = {"legit": legit_path, "phish": phish_path}
    hashes = {name: sha256_file(path) for name, path in paths.items()}
    if any(hashes[name] != intake["files"][name]["sha256"] for name in paths):
        raise Phish360CohortError("Phish360 archive changed since intake")
    if sha256_file(poc_matrix) != intake["poc_matrix_sha256"]:
        raise Phish360CohortError("CompPhish matrix changed since intake")
    if sha256_file(poc_html_zip) != config["poc_html_zip_sha256"]:
        raise Phish360CohortError("CompPhish HTML archive hash mismatch")

    # Match the intake audit's registrable-domain rule, including private suffixes
    # in the parent domain. A narrower private-suffix rule would miss prior overlap.
    extract = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=False,
                                    cache_dir=None)
    prior_urls, _, prior_regs = _poc_keys(poc_matrix, extract)
    prior_templates = _poc_templates(poc_html_zip)
    rows: list[dict] = []
    for name, path in paths.items():
        parquet = pq.ParquetFile(path)
        if parquet.metadata.num_rows != intake["files"][name]["rows"]:
            raise Phish360CohortError("Phish360 class row count changed")
        if not {"Class", "URL", "full_html"} <= set(parquet.schema_arrow.names):
            raise Phish360CohortError("Missing Phish360 cohort columns")
        index = 0
        for batch in parquet.iter_batches(batch_size=64, columns=["Class", "URL", "full_html"]):
            data = batch.to_pydict()
            for label, url, html in zip(data["Class"], data["URL"], data["full_html"]):
                if label != name or not isinstance(url, str) or not isinstance(html, str) or not html:
                    raise Phish360CohortError("Invalid class, URL, or HTML in Phish360")
                try:
                    canonical = _canonical_url(url)
                except ValueError:
                    canonical = ""
                scheme = urlsplit(url).scheme.lower() if canonical else ""
                _, domain = _host_and_registrable(url, extract)
                template = _template(html)
                raw_url_key = hashlib.sha256(url.strip().encode("utf-8")).digest()
                rows.append({
                    "row_id": f"{name}:{index}", "label": name,
                    "domain": domain, "template": template,
                    "canonical_url": _sha(canonical) if canonical else "",
                    "html_sha256": _sha(html),
                    "invalid_url": not canonical or scheme not in {"http", "https"} or not domain,
                    "poc_overlap": (bool(domain and hashlib.sha256(domain.encode()).digest() in prior_regs)
                                    or template in prior_templates or raw_url_key in prior_urls),
                })
                index += 1
        if index != parquet.metadata.num_rows:
            raise Phish360CohortError("Phish360 row iteration count changed")

    components = _Components({row["row_id"] for row in rows})
    first_domain: dict[str, str] = {}
    first_template: dict[str, str] = {}
    for row in rows:
        for key, first in ((row["domain"], first_domain), (row["template"], first_template)):
            if not key:
                continue
            if key in first:
                components.join(row["row_id"], first[key])
            else:
                first[key] = row["row_id"]
    members: dict[str, list[dict]] = defaultdict(list)
    for row in rows:
        members[components.root(row["row_id"])].append(row)

    url_labels: dict[str, set[str]] = defaultdict(set)
    html_labels: dict[str, set[str]] = defaultdict(set)
    for row in rows:
        if row["canonical_url"]:
            url_labels[row["canonical_url"]].add(row["label"])
        html_labels[row["html_sha256"]].add(row["label"])
    conflicting_urls = {key for key, labels in url_labels.items() if len(labels) > 1}
    conflicting_html = {key for key, labels in html_labels.items() if len(labels) > 1}

    private: list[dict] = []
    reasons = Counter()
    group_reasons = Counter()
    partition_rows: dict[str, Counter] = defaultdict(Counter)
    partition_groups = Counter()
    group_sizes = []
    for group_rows in members.values():
        group_id = "g-" + _sha("\n".join(sorted(row["row_id"] for row in group_rows)))[:24]
        reason = ("poc_overlap" if any(row["poc_overlap"] for row in group_rows) else
                  "conflicting_exact_content" if any(
                      row["canonical_url"] in conflicting_urls or row["html_sha256"] in conflicting_html
                      for row in group_rows) else
                  "invalid_url" if any(row["invalid_url"] for row in group_rows) else "")
        if reason:
            partition = "excluded"
            group_reasons[reason] += 1
        else:
            fraction = int(_sha(config["split_seed"] + ":" + group_id)[:16], 16) / 16**16
            partition = ("train" if fraction < 0.6 else
                         "development" if fraction < 0.8 else "held_out")
            partition_groups[partition] += 1
        group_sizes.append(len(group_rows))
        for row in group_rows:
            if reason:
                reasons[reason] += 1
            partition_rows[partition][row["label"]] += 1
            private.append({"row_id": row["row_id"], "label": row["label"],
                            "group_id": group_id, "partition": partition,
                            "exclusion_reason": reason})
    private.sort(key=lambda row: row["row_id"])
    summary = {
        "schema_version": 1,
        "dataset": "Phish360 author-published class Parquet",
        "scope": config["claim_scope"],
        "input_sha256": {"config": sha256_file(config_path),
                         "intake_config": sha256_file(intake_config_path),
                         "legit": hashes["legit"], "phish": hashes["phish"],
                         "poc_matrix": sha256_file(poc_matrix),
                         "poc_html_zip": sha256_file(poc_html_zip)},
        "rows_total": len(rows), "groups_total": len(members),
        "group_max_rows": max(group_sizes),
        "groups_with_both_labels": sum(len({row["label"] for row in group_rows}) > 1
                                      for group_rows in members.values()),
        "direct_poc_overlap_rows": sum(row["poc_overlap"] for row in rows),
        "conflicting_exact_url_keys": len(conflicting_urls),
        "conflicting_exact_html_keys": len(conflicting_html),
        "excluded_rows_by_priority_reason": dict(sorted(reasons.items())),
        "excluded_groups_by_priority_reason": dict(sorted(group_reasons.items())),
        "partition_rows": {name: dict(sorted(counts.items()))
                           for name, counts in sorted(partition_rows.items())},
        "partition_groups": dict(sorted(partition_groups.items())),
        "group_rule": config["group_rule"],
        "split_seed": config["split_seed"],
        "split_thresholds": config["split_thresholds"],
        "source_urls_requested": False,
        "model_scores_computed": False,
        "held_out_attack_outcomes_opened": False,
    }
    if sum(sum(x.values()) for x in partition_rows.values()) != len(rows):
        raise Phish360CohortError("Partition coverage does not match all rows")
    return summary, private
