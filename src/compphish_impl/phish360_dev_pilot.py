"""Development-only Phish360 data-quality and inert source-edit pilot."""

from __future__ import annotations

import hashlib
import heapq
import json
import re
import statistics
from collections import Counter, defaultdict
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

from .feature_edit_audit import EDIT_NAMES, _edit, extract_features
from .provenance import sha256_file


class Phish360PilotError(ValueError):
    """A frozen input or development-only pilot invariant failed."""


class _Visible(HTMLParser):
    def __init__(self, max_chars: int):
        super().__init__(convert_charrefs=True)
        self.max_chars = max_chars
        self.chunks: list[str] = []
        self.size = 0
        self.skip = 0
        self.truncated = False

    def handle_starttag(self, tag, attrs):
        if tag in {"script", "style", "noscript"}:
            self.skip += 1

    def handle_endtag(self, tag):
        if tag in {"script", "style", "noscript"} and self.skip:
            self.skip -= 1

    def handle_data(self, data):
        if self.skip or not data:
            return
        remaining = self.max_chars - self.size
        if remaining <= 0:
            self.truncated = True
            return
        self.chunks.append(data[:remaining])
        self.size += min(len(data), remaining)
        self.truncated |= len(data) > remaining

    def tokens(self) -> list[str]:
        return re.findall(r"[a-z0-9]+", " ".join(self.chunks).casefold())


def _sketch(tokens: list[str], width: int, count: int) -> tuple[tuple[int, ...], int]:
    if len(tokens) < width:
        return (), 0
    shingles = {int.from_bytes(hashlib.blake2b(" ".join(tokens[i:i + width]).encode(),
                                            digest_size=8).digest(), "big")
                for i in range(len(tokens) - width + 1)}
    return tuple(sorted(heapq.nsmallest(count, shingles))), len(shingles)


def _simhash(sketch: tuple[int, ...]) -> int:
    votes = [0] * 64
    for item in sketch:
        for bit in range(64):
            votes[bit] += 1 if item & (1 << bit) else -1
    return sum(1 << bit for bit, value in enumerate(votes) if value > 0)


def _screen_near_duplicates(profiles: list[dict], rule: dict) -> dict:
    buckets: dict[tuple[int, int], list[int]] = defaultdict(list)
    for index, row in enumerate(profiles):
        if row["shingles"] < rule["minimum_shingles"]:
            continue
        for band in range(4):
            buckets[(band, (row["simhash"] >> (16 * band)) & 0xffff)].append(index)
    candidate_pairs: set[tuple[int, int]] = set()
    skipped_buckets = 0
    for members in buckets.values():
        if len(members) > rule["max_bucket_rows"]:
            skipped_buckets += 1
            continue
        for position, a in enumerate(members):
            for b in members[position + 1:]:
                if profiles[a]["partition"] != profiles[b]["partition"] and profiles[a]["group"] != profiles[b]["group"]:
                    candidate_pairs.add((min(a, b), max(a, b)))
    matches = 0
    same_label = 0
    exact_visible_text = 0
    matched_groups = set()
    for a, b in candidate_pairs:
        left, right = profiles[a], profiles[b]
        if (left["simhash"] ^ right["simhash"]).bit_count() > rule["maximum_hamming_distance"]:
            continue
        one, two = set(left["sketch"]), set(right["sketch"])
        if len(one & two) / len(one | two) >= rule["minimum_sketch_jaccard"]:
            matches += 1
            same_label += left["label"] == right["label"]
            exact_visible_text += left["text_sha256"] == right["text_sha256"]
            matched_groups.add((left["group"], right["group"]))
    return {"eligible_rows": sum(row["shingles"] >= rule["minimum_shingles"] for row in profiles),
            "ineligible_short_text_rows": sum(row["shingles"] < rule["minimum_shingles"] for row in profiles),
            "truncated_visible_text_rows": sum(row["truncated"] for row in profiles),
            "skipped_large_lsh_buckets": skipped_buckets,
            "cross_partition_candidate_pairs": len(candidate_pairs),
            "cross_partition_high_similarity_pairs": matches,
            "cross_partition_high_similarity_same_label_pairs": same_label,
            "cross_partition_high_similarity_exact_visible_text_pairs": exact_visible_text,
            "cross_partition_high_similarity_group_pairs": len(matched_groups),
            "screen_is_exhaustive": False}


def audit_phish360_development(config_path: Path, intake_path: Path, cohort_aggregate_path: Path,
                               membership_path: Path, legit_path: Path, phish_path: Path) -> dict:
    """Never parse or score held-out records; return aggregate diagnostics only."""
    try:
        import pyarrow.parquet as pq
        import tldextract
    except ImportError as exc:
        raise Phish360PilotError("Install phish360-intake and research dependencies") from exc
    config = json.loads(config_path.read_text())
    intake = json.loads(intake_path.read_text())
    cohort = json.loads(cohort_aggregate_path.read_text())
    sample_per_label = config.get("sample_per_label")
    if (config.get("schema_version") != 1 or config.get("source_split") != ["train", "development"]
            or config.get("edit_split") != "development" or type(sample_per_label) is not int
            or not 1 <= sample_per_label <= 100
            or config.get("edits") != list(EDIT_NAMES)):
        raise Phish360PilotError("Unexpected pilot configuration")
    rule = config.get("near_duplicate_screen", {})
    if rule != {"max_visible_chars": 100000, "minimum_shingles": 20, "shingle_tokens": 5,
                "sketch_size": 256, "max_bucket_rows": 100,
                "maximum_hamming_distance": 3, "minimum_sketch_jaccard": 0.9}:
        raise Phish360PilotError("Unexpected near-duplicate screen configuration")
    if sha256_file(membership_path) != config["membership_sha256"] or config["membership_sha256"] != cohort["private_membership_sha256"]:
        raise Phish360PilotError("Membership differs from Step 11")
    paths = {"legit": legit_path, "phish": phish_path}
    if any(sha256_file(path) != intake["files"][name]["sha256"] for name, path in paths.items()):
        raise Phish360PilotError("Phish360 archive differs from Step 10")
    membership = {}
    with membership_path.open(encoding="utf-8") as stream:
        for line in stream:
            row = json.loads(line)
            if row["row_id"] in membership:
                raise Phish360PilotError("Duplicate membership row")
            membership[row["row_id"]] = row
    if len(membership) != cohort["rows_total"]:
        raise Phish360PilotError("Membership row count differs from Step 11")

    suffix = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)
    stats: dict[str, dict[str, Counter]] = defaultdict(lambda: defaultdict(Counter))
    lengths: dict[str, dict[str, list[int]]] = defaultdict(lambda: defaultdict(list))
    folder_prefixes: dict[str, set[str]] = defaultdict(set)
    dataset_names: dict[str, set[str]] = defaultdict(set)
    profiles = []
    selected: dict[str, list[tuple[str, str, str, str]]] = defaultdict(list)
    # Selection is declared by group and row ordinal, independent of source contents.
    chosen = {}
    for label in paths:
        candidates = sorted((row for row in membership.values()
                             if row["label"] == label and row["partition"] == "development"),
                            key=lambda row: hashlib.sha256((config["sample_seed"] + ":" + row["group_id"]
                                                             + ":" + row["row_id"]).encode()).hexdigest())
        groups = set()
        for row in candidates:
            if row["group_id"] not in groups:
                chosen[row["row_id"]] = row
                groups.add(row["group_id"])
            if len(groups) == sample_per_label:
                break
        if len(groups) != sample_per_label:
            raise Phish360PilotError("Not enough development groups for edit sample")

    for label, path in paths.items():
        parquet = pq.ParquetFile(path)
        columns = ["URL", "full_html", "folder_name", "dataset_name", "SSL"]
        if not set(columns) <= set(parquet.schema_arrow.names):
            raise Phish360PilotError("Missing Phish360 pilot columns")
        index = 0
        for batch in parquet.iter_batches(batch_size=32, columns=columns):
            data = batch.to_pydict()
            for url, html, folder, dataset, ssl in zip(*(data[key] for key in columns)):
                row_id = f"{label}:{index}"
                assignment = membership.get(row_id)
                index += 1
                if assignment is None:
                    raise Phish360PilotError("Archive row is absent from membership")
                partition = assignment["partition"]
                if partition not in {"train", "development"}:
                    continue
                if not isinstance(url, str) or not isinstance(html, str):
                    raise Phish360PilotError("Missing URL or HTML in retained row")
                scheme = urlsplit(url).scheme.lower() or "missing"
                stats[partition][label]["rows"] += 1
                stats[partition][label]["https"] += scheme == "https"
                stats[partition][label]["http"] += scheme == "http"
                stats[partition][label]["ssl_metadata_agrees"] += (ssl is True) == (scheme == "https")
                prefix = str(folder or "")[:1]
                stats[partition][label]["folder_prefix_label_match"] += prefix == ("L" if label == "legit" else "P")
                folder_prefixes[label].add(prefix)
                dataset_names[label].add(str(dataset))
                lengths[partition][label].append(len(html.encode("utf-8")))
                visible = _Visible(rule["max_visible_chars"])
                visible.feed(html)
                tokens = visible.tokens()
                sketch, shingles = _sketch(tokens, rule["shingle_tokens"], rule["sketch_size"])
                profiles.append({"partition": partition, "group": assignment["group_id"], "label": label,
                                 "sketch": sketch, "shingles": shingles,
                                 "simhash": _simhash(sketch) if sketch else 0,
                                 "text_sha256": hashlib.sha256(" ".join(tokens).encode()).hexdigest(),
                                 "truncated": visible.truncated})
                if row_id in chosen:
                    selected[label].append((row_id, assignment["group_id"], url, html))
        if index != intake["files"][label]["rows"]:
            raise Phish360PilotError("Archive row count differs from intake")
    if any(len(selected[label]) != sample_per_label for label in paths):
        raise Phish360PilotError("Selected edit rows absent from archive")

    edit = {name: Counter() for name in EDIT_NAMES}
    sample_groups = set()
    baseline_failures = 0
    for label, items in selected.items():
        for _, group, url, html in items:
            sample_groups.add(group)
            try:
                baseline, _ = extract_features(url, html, suffix)
            except (ValueError, TypeError):
                baseline_failures += 1
                continue
            for name in EDIT_NAMES:
                edit[name]["sampled"] += 1
                try:
                    result = _edit(name, url, html, baseline)
                    if result is None:
                        edit[name]["ineligible"] += 1
                        continue
                    edited, _ = extract_features(result[0], result[1], suffix)
                    target = {"append_url_path_segment": "no_of_slashes_inpath",
                              "append_url_query_key": "num_query_params",
                              "append_inert_image": "no_of_images",
                              "replace_generic_title": "has_missing_title"}[name]
                    if edited[target] == baseline[target]:
                        edit[name]["target_unchanged"] += 1
                    else:
                        edit[name]["target_changed"] += 1
                    edit[name]["collateral_changed_total"] += sum(edited[key] != value for key, value in baseline.items() if key != target)
                except (ValueError, TypeError):
                    edit[name]["parse_or_edit_failure"] += 1

    quality = {partition: {label: {
        **dict(counts), "html_bytes_median": statistics.median(lengths[partition][label]),
        "html_bytes_p95": sorted(lengths[partition][label])[int(.95 * (len(lengths[partition][label]) - 1))],
    } for label, counts in by_label.items()} for partition, by_label in stats.items()}
    screen = _screen_near_duplicates(profiles, rule)
    return {"schema_version": 1, "dataset": "Phish360", "scope": "train/development quality and development-only inert edit pilot",
            "input_sha256": {"config": sha256_file(config_path), "intake": sha256_file(intake_path),
                             "cohort_aggregate": sha256_file(cohort_aggregate_path),
                             "membership": sha256_file(membership_path),
                             **{name: sha256_file(path) for name, path in paths.items()}},
            "quality_by_partition_and_label": quality,
            "folder_prefix_sets_by_label": {label: sorted(values) for label, values in folder_prefixes.items()},
            "dataset_name_unique_counts_by_label": {label: len(values) for label, values in dataset_names.items()},
            "near_duplicate_screen": screen,
            "edit_sample_rows": sum(map(len, selected.values())),
            "edit_sample_distinct_groups": len(sample_groups),
            "baseline_feature_parse_failures": baseline_failures,
            "edits": {name: dict(sorted(counts.items())) for name, counts in edit.items()},
            "held_out_rows_analyzed": 0, "detector_trained": False,
            "attack_outcomes_computed": False, "source_urls_requested": False}
