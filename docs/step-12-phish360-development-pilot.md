# Step 12: Phish360 development-only quality and source-edit pilot

**Status (15 December 2026): completed, but the current Step 11 split is a no-go for detector training.** The data-only similarity screen found cross-partition pages that may compromise train/development separation. No detector was trained, no attack outcome was computed, and no held-out page was parsed for this pilot.

## Fixed scope and method

The [versioned pilot configuration](../configs/phish360_dev_pilot_v1.json) pins the Step 11 private membership SHA-256, the Phish360 archive hashes through the intake configuration, a 100-per-class development sample, four inert edit types, and the text-similarity screen. The audit streams past excluded and held-out rows without deriving diagnostics from them. It analyzes 6,088 training and 1,894 development rows. The 200 edit rows come from 200 distinct development connected groups selected by a hash independent of source content.

The duplicate screen extracts visible text from inert HTML, excluding script/style/noscript text. It tokenizes ASCII words, hashes five-token shingles, retains the 256 lowest shingle hashes, and uses a four-band 64-bit SimHash candidate screen. A pair is flagged at Hamming distance at most 3 and sketch Jaccard at least 0.9. It compares **training with development** across different Step 11 groups. This is a screen, not an exhaustive near-duplicate proof: 496 short-text rows were ineligible and 96 pages reached the 100,000-visible-character cap. No candidate bucket exceeded the 100-row cap.

For each selected development page, the auditor extracts the twelve registered source features, applies each eligible edit to a fresh copy of its archived URL/HTML, and re-extracts all twelve. It records intended and collateral feature changes. It makes no network request and does not test whether a changed URL route or edited page functions.

## Findings

| Check | Result |
| --- | ---: |
| Training/development rows screened | 7,982 |
| Cross-partition similarity candidates | 2,145 pairs |
| High-similarity cross-group train/development pairs | **92 pairs, 52 group pairs** |
| Of those, identical normalized visible text | **70 pairs** |
| Of those, same class label | 92 pairs |
| Edit sample / distinct groups | 200 / 200 |
| Baseline feature parser failures | 0 |
| Path edit: intended changes | 200 / 200 |
| Query edit: intended changes | 200 / 200 |
| Inert image edit: intended changes | 200 / 200 |
| Generic-title edit: eligible and intended changes | 1 / 200 |

The [aggregate record](../data/manifests/step12_phish360_dev_pilot_aggregate.json) gives class and partition denominators, median and 95th-percentile HTML sizes, edit eligibility, and collateral-change totals. URL edits changed other URL-derived features in 599 and 600 instances across 200 rows; the image and title edits changed no other registered features in this sample. This is syntactic source-edit feasibility only.

The `folder_name` metadata starts with `L` in all 4,791 legitimate training/development rows and `P` in all 3,191 phishing rows. It therefore discloses the label in these records and **must not enter any detector, prior, cue, or split-dependent feature**. `dataset_name` is constant and should also be excluded. The two classes differ in page size: development median HTML is 58,727 bytes for legitimate pages and 17,251 bytes for phishing pages. This could reflect collection differences; it is not evidence of maliciousness by itself. HTTPS occurs in both classes and is a poor standalone class explanation. Source-feed and collection-date fields remain absent.

## Decision

The 70 identical-visible-text cross-partition pairs are concrete enough to stop training on the current Step 11 membership until they are inspected and linked or excluded under a declared content rule. The other 22 high-similarity pairs also require review. Because the screen is non-exhaustive, passing a revised check will narrow, not eliminate, near-duplicate risk. The Step 11 membership remains an auditable historical version and must not be silently overwritten. A revised prospective grouping/split can be created before model or attack outcomes are opened, with a new configuration and membership hash. The current run's held-out attack outcomes remain unopened.

The title edit has 0.5% eligibility in the selected development sample, so it should not be treated as a generally available source-edit coordinate. The next protocol must explicitly whitelist source-derived URL/HTML features and prohibit label-coded folder metadata. Detector training and all-start cue or binary-only attack evaluation are **not authorized by this pilot** until the grouping and shortcut gates are resolved.

## Reproduce

With the Step 10 and Step 11 hash-pinned private files available locally:

```sh
PYTHONPATH=src .venv/bin/python -m compphish_impl audit-phish360-development \
  --config configs/phish360_dev_pilot_v1.json \
  --intake-config configs/phish360_intake_v1.json \
  --cohort-aggregate data/manifests/step11_phish360_cohort_aggregate.json \
  --membership .runs/step11-phish360-cohort-v2/private_membership.jsonl \
  --legit .runs/step10-phish360/Phish360_legit.parquet \
  --phish .runs/step10-phish360/Phish360_phish.parquet \
  --output-dir .runs/step12-phish360-dev-pilot-recheck
```

The output directory must not exist. The targeted test checks that held-out HTML is not parsed, changed membership is refused, and a cross-partition duplicate is detected. The local aggregate was separately checked against Step 11 train/development counts and the four edit denominators.

**Next step:** inspect the flagged train/development pairs privately, define a conservative content-link rule, and rebuild the prospective cohort across all raw pages without model or attack scoring. Rerun the quality and edit pilot on the new membership before training.
