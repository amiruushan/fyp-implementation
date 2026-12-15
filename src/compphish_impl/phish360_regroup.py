"""Versioned data-only content regrouping of the Step 11 Phish360 cohort."""

from __future__ import annotations

import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path

from .data_audit import _Components
from .phish360_dev_pilot import _Visible, _simhash, _sketch
from .provenance import sha256_file


class Phish360RegroupError(ValueError):
    """The prospective regrouping input or invariant failed."""


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def regroup_profiles(previous: list[dict], profiles: list[dict], config: dict) -> tuple[dict, list[dict]]:
    """Link old groups by content, then split new components by a fixed hash."""
    rule = config["content_screen"]
    prior = {row["row_id"]: row for row in previous}
    profile = {row["row_id"]: row for row in profiles}
    if len(prior) != len(previous) or len(profile) != len(profiles) or set(prior) != set(profile):
        raise Phish360RegroupError("Profile and previous membership rows disagree")
    components = _Components(set(prior))
    first_group = {}
    for row in previous:
        group = row["group_id"]
        if group in first_group:
            components.join(row["row_id"], first_group[group])
        else:
            first_group[group] = row["row_id"]

    first_text = {}
    exact_text_edges = 0
    for row in profiles:
        if row["shingles"] < rule["minimum_shingles"]:
            continue
        key = row["text_sha256"]
        if key in first_text:
            if components.root(row["row_id"]) != components.root(first_text[key]):
                exact_text_edges += 1
            components.join(row["row_id"], first_text[key])
        else:
            first_text[key] = row["row_id"]

    buckets: dict[tuple[int, int], list[int]] = defaultdict(list)
    for index, row in enumerate(profiles):
        if row["shingles"] >= rule["minimum_shingles"]:
            for band in range(4):
                buckets[(band, (row["simhash"] >> (16 * band)) & 0xffff)].append(index)
    candidates: set[tuple[int, int]] = set()
    skipped_buckets = 0
    for indices in buckets.values():
        if len(indices) > rule["max_bucket_rows"]:
            skipped_buckets += 1
            continue
        for position, a in enumerate(indices):
            for b in indices[position + 1:]:
                if prior[profiles[a]["row_id"]]["group_id"] != prior[profiles[b]["row_id"]]["group_id"]:
                    candidates.add((min(a, b), max(a, b)))
    if skipped_buckets:
        raise Phish360RegroupError("Oversized similarity bucket requires a new protocol")

    similar_pairs = 0
    similar_cross_old_partition_pairs = 0
    new_similarity_links = 0
    for a, b in sorted(candidates):
        left, right = profiles[a], profiles[b]
        if (left["simhash"] ^ right["simhash"]).bit_count() > rule["maximum_hamming_distance"]:
            continue
        one, two = set(left["sketch"]), set(right["sketch"])
        if len(one & two) / len(one | two) < rule["minimum_sketch_jaccard"]:
            continue
        similar_pairs += 1
        left_id, right_id = left["row_id"], right["row_id"]
        similar_cross_old_partition_pairs += prior[left_id]["partition"] != prior[right_id]["partition"]
        if components.root(left_id) != components.root(right_id):
            new_similarity_links += 1
        components.join(left_id, right_id)

    members: dict[str, list[str]] = defaultdict(list)
    for row_id in sorted(prior):
        members[components.root(row_id)].append(row_id)
    retained_groups = Counter()
    partition_rows: dict[str, Counter] = defaultdict(Counter)
    exclusion_reasons = Counter()
    output = []
    for ids in members.values():
        group_id = "g-" + _sha("\n".join(sorted(ids)))[:24]
        prior_exclusions = {prior[row_id]["exclusion_reason"] for row_id in ids
                            if prior[row_id]["partition"] == "excluded"}
        if prior_exclusions:
            partition = "excluded"
            reason = ("poc_overlap" if "poc_overlap" in prior_exclusions else
                      "conflicting_exact_content" if "conflicting_exact_content" in prior_exclusions else
                      "invalid_url")
            exclusion_reasons[reason] += len(ids)
        else:
            reason = ""
            fraction = int(_sha(config["split_seed"] + ":" + group_id)[:16], 16) / 16**16
            partition = "train" if fraction < .6 else "development" if fraction < .8 else "held_out"
            retained_groups[partition] += 1
        for row_id in ids:
            row = prior[row_id]
            partition_rows[partition][row["label"]] += 1
            output.append({"row_id": row_id, "label": row["label"], "group_id": group_id,
                           "partition": partition, "exclusion_reason": reason})
    output.sort(key=lambda row: row["row_id"])
    new_by_id = {row["row_id"]: row for row in output}
    if any(new_by_id[profiles[a]["row_id"]]["group_id"] != new_by_id[profiles[b]["row_id"]]["group_id"]
           for a, b in candidates
           if (profiles[a]["simhash"] ^ profiles[b]["simhash"]).bit_count() <= rule["maximum_hamming_distance"]
           and len(set(profiles[a]["sketch"]) & set(profiles[b]["sketch"])) /
               len(set(profiles[a]["sketch"]) | set(profiles[b]["sketch"])) >= rule["minimum_sketch_jaccard"]):
        raise Phish360RegroupError("A screened high-similarity pair crosses new groups")
    aggregate = {
        "schema_version": 2, "dataset": "Phish360 author-published class Parquet",
        "scope": config["claim_scope"], "group_rule": config["group_rule"],
        "split_seed": config["split_seed"], "split_thresholds": config["split_thresholds"],
        "rows_total": len(output), "groups_total": len(members),
        "group_max_rows": max(map(len, members.values())),
        "groups_with_both_labels": sum(len({prior[row_id]["label"] for row_id in ids}) > 1
                                      for ids in members.values()),
        "old_groups_total": len(first_group),
        "exact_visible_text_new_component_links": exact_text_edges,
        "similarity_candidate_pairs_across_old_groups": len(candidates),
        "high_similarity_pairs_across_old_groups": similar_pairs,
        "high_similarity_pairs_across_old_partitions": similar_cross_old_partition_pairs,
        "high_similarity_new_component_links": new_similarity_links,
        "skipped_large_lsh_buckets": skipped_buckets,
        "short_text_rows_not_screened": sum(row["shingles"] < rule["minimum_shingles"] for row in profiles),
        "truncated_visible_text_rows": sum(row["truncated"] for row in profiles),
        "prior_excluded_rows": sum(row["partition"] == "excluded" for row in previous),
        "excluded_rows_by_priority_reason": dict(sorted(exclusion_reasons.items())),
        "partition_rows": {name: dict(sorted(counts.items())) for name, counts in sorted(partition_rows.items())},
        "partition_groups": dict(sorted(retained_groups.items())),
        "model_scores_computed": False, "held_out_attack_outcomes_opened": False,
        "source_urls_requested": False, "content_screen_exhaustive": False,
    }
    return aggregate, output


def build_phish360_regroup(config_path: Path, intake_path: Path, previous_aggregate_path: Path,
                           previous_membership_path: Path, legit_path: Path,
                           phish_path: Path) -> tuple[dict, list[dict]]:
    try:
        import pyarrow.parquet as pq
    except ImportError as exc:
        raise Phish360RegroupError("Install the optional phish360 dependencies") from exc
    config = json.loads(config_path.read_text(encoding="utf-8"))
    intake = json.loads(intake_path.read_text(encoding="utf-8"))
    previous_aggregate = json.loads(previous_aggregate_path.read_text(encoding="utf-8"))
    rule = {"max_visible_chars": 100000, "minimum_shingles": 20, "shingle_tokens": 5,
            "sketch_size": 256, "max_bucket_rows": 100,
            "maximum_hamming_distance": 3, "minimum_sketch_jaccard": .9}
    if (config.get("schema_version") != 2 or
            config.get("group_rule") != "step11_component_or_visible_text_exact_or_step12_high_similarity_v2" or
            config.get("exclusion_rule") != "exclude_whole_component_if_any_step11_member_excluded" or
            config.get("split_thresholds") != {"train": .6, "development": .8} or
            config.get("content_screen") != rule):
        raise Phish360RegroupError("Unexpected regrouping protocol")
    if (sha256_file(previous_membership_path) != config["previous_membership_sha256"] or
            sha256_file(previous_aggregate_path) != config["previous_aggregate_sha256"] or
            previous_aggregate["private_membership_sha256"] != config["previous_membership_sha256"]):
        raise Phish360RegroupError("Step 11 membership or aggregate changed")
    paths = {"legit": legit_path, "phish": phish_path}
    hashes = {name: sha256_file(path) for name, path in paths.items()}
    if any(hashes[name] != intake["files"][name]["sha256"] for name in paths):
        raise Phish360RegroupError("Phish360 archive hash changed")
    with previous_membership_path.open(encoding="utf-8") as stream:
        previous = [json.loads(line) for line in stream]
    profiles = []
    for label, path in paths.items():
        parquet = pq.ParquetFile(path)
        index = 0
        for batch in parquet.iter_batches(batch_size=32, columns=["full_html"]):
            for html in batch.column(0).to_pylist():
                if not isinstance(html, str) or not html:
                    raise Phish360RegroupError("Missing Phish360 HTML")
                visible = _Visible(rule["max_visible_chars"])
                visible.feed(html)
                tokens = visible.tokens()
                sketch, shingles = _sketch(tokens, rule["shingle_tokens"], rule["sketch_size"])
                profiles.append({"row_id": f"{label}:{index}", "text_sha256": _sha(" ".join(tokens)),
                                 "sketch": sketch, "shingles": shingles,
                                 "simhash": _simhash(sketch) if sketch else 0,
                                 "truncated": visible.truncated})
                index += 1
        if index != intake["files"][label]["rows"]:
            raise Phish360RegroupError("Phish360 row count changed")
    aggregate, membership = regroup_profiles(previous, profiles, config)
    if aggregate["rows_total"] != previous_aggregate["rows_total"]:
        raise Phish360RegroupError("Regrouped population changed")
    aggregate["input_sha256"] = {
        "config": sha256_file(config_path), "intake": sha256_file(intake_path),
        "previous_aggregate": sha256_file(previous_aggregate_path),
        "previous_membership": sha256_file(previous_membership_path),
        **hashes,
    }
    return aggregate, membership
