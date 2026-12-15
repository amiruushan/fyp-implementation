# Step 13: revise Phish360 content groups before training

**Status (15 December 2026): versioned replacement membership built and development screen rerun.** The Step 12 pilot found 92 high-similarity train/development page pairs, including 70 pairs with identical normalized visible text. Those results were data-quality diagnostics, not detector or attack outcomes. This step replaces the Step 11 prospective membership before fitting any Phish360 model. The Step 11 manifest remains an immutable historical record.

## Declared regrouping rule

The [v2 configuration](../configs/phish360_regroup_v2.json) pins the Step 11 membership and aggregate hashes, source file hashes through the Step 10 intake, the content-link rule, and a new deterministic group-hash split seed. Every Step 11 connected group stays intact. All 10,748 archived HTML strings are parsed as inert data for visible text; no URL is requested. Rows are linked when they have either identical normalized visible text with at least 20 distinct five-token shingles, or pass the same high-similarity rule used in Step 12: four-band SimHash candidates, Hamming distance at most 3, and a 256-minimum-shingle sketch Jaccard of at least 0.9. Transitive closure creates new groups. A group touching any Step 11 excluded row is excluded in full; otherwise the fixed 60/20/20 group-hash thresholds assign training, development, or held-out membership.

The content screen ran on the entire archive **only to define data membership**, including pages provisionally reserved by Step 11. It did not read a detector verdict, edit outcome, or test statistic from those pages. The Step 12 inspection showed that all 92 flagged train/development pairs had the same class label; 70 had exactly the same normalized visible text. The other pairs were linked conservatively under the declared similarity rule, without asserting that every pair is the same real website. The rule is heuristic and not exhaustive: 696 pages had insufficient visible text and 123 reached the 100,000-character cap. No similarity bucket was skipped because of the 100-row cap.

## New membership

| Partition | Legitimate rows | Phishing rows | Total rows | Groups |
| --- | ---: | ---: | ---: | ---: |
| Training | 3,616 | 2,398 | 6,014 | 4,991 |
| Development | 1,177 | 682 | 1,859 | 1,606 |
| Held-out | 1,226 | 832 | 2,058 | 1,660 |
| Excluded | 397 | 420 | 817 | 285 |
| **All** | **6,416** | **4,332** | **10,748** | **8,542** |

The [public regrouping aggregate](../data/manifests/step13_phish360_regroup_aggregate.json) records 102 exact-visible-text links and 50 additional high-similarity links between previously separate components. The 802 prior excluded rows remain excluded; content linkage expands that exclusion to 817. The largest group remains 148 rows. The private row-level membership is in ignored `.runs/` with SHA-256 `2f838c1dda6742439f250775343cf09ace23bfc47bea4e2c92f6e235b9247301`. Independent checks found zero old groups split across new groups and zero new groups crossing partitions.

The [v2 development pilot aggregate](../data/manifests/step13_phish360_dev_pilot_v2_aggregate.json) covers 6,014 training and 1,859 development rows. It found **zero flagged high-similarity train/development pairs** under the declared screen, among 1,924 cross-partition candidates. It still cannot prove absence of all near duplicates because 535 retained training/development rows had insufficient text and 92 reached the visible-text cap. The fresh 200-row, 200-group edit sample had zero baseline parser failures; path, query, and image targets changed in all 200 attempts, while generic-title replacement was eligible and changed the flag in 6/200. These are source-syntax checks, not functioning-page tests.

## Decision

The specific Step 12 train/development content-link failure is resolved under the declared v2 screen. This supports proceeding to a **development-only detector-training pilot** on the v2 membership. It does not authorize a confirmatory held-out attack run or a claim that all near duplicates, acquisition shortcuts, or functional page constraints have been ruled out. `folder_name` still encodes the label and must be barred from detector, prior, cue, and attack features. Only explicitly registered URL/HTML-derived features may be used. The public files still lack per-row collection dates and source-feed identifiers, so any later claim remains within-archive external validation.

## Reproduce

With the hash-pinned private files available, run the regrouping into a new ignored directory:

```sh
PYTHONPATH=src .venv/bin/python -m compphish_impl regroup-phish360 \
  --config configs/phish360_regroup_v2.json \
  --intake-config configs/phish360_intake_v1.json \
  --previous-aggregate data/manifests/step11_phish360_cohort_aggregate.json \
  --previous-membership .runs/step11-phish360-cohort-v2/private_membership.jsonl \
  --legit .runs/step10-phish360/Phish360_legit.parquet \
  --phish .runs/step10-phish360/Phish360_phish.parquet \
  --output-dir .runs/step13-phish360-regroup-recheck
```

Then rerun `audit-phish360-development` with `configs/phish360_dev_pilot_v2.json`, the newly generated aggregate and membership, and the same Parquet files. The regrouping command refuses changed input hashes and outputs only an aggregate plus an ignored private membership. Targeted synthetic tests cover exact and high-similarity links, old-group preservation, exclusion propagation, and deterministic assignment. The real membership and development counts were checked independently against their aggregate files.

**Next step:** fit and validate detector baselines and a stronger source-derived model using v2 training/development only. Predeclare a strict input-feature whitelist that excludes `folder_name`, `dataset_name`, and all other collection metadata. Gate performance, shortcut sensitivity, and source-edit feasibility before any later attack protocol freeze.
