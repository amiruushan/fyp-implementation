# Step 11: Phish360 connected groups and prospective cohort split

**Status (15 December 2026): grouped membership created; development feasibility and detector training remain pending.** This step used the two author-linked Phish360 Parquet files from Step 10 and the local CompPhish matrix and HTML archive. It did not train a detector, compute a model score, visit a source URL, or run an attack on any partition.

## Fixed construction rule

The [versioned configuration](../configs/phish360_cohort_v1.json) pins the input archive hashes, group rule, exclusion rule, seed, and 60/20/20 group-hash split thresholds. A row is linked to another row if it has the same registrable domain or the same normalized HTML template under the original CompPhish template parser. The transitive closure of those links is a group. This parser normalizes tags, selected attributes, and text; it does **not** prove that every near-duplicate page belongs to the same group.

The complete CompPhish matrix and HTML archive are checked by hash. An entire Phish360 group is excluded if any member shares a registrable domain, an exact URL, or a normalized HTML template with CompPhish. An entire group is also excluded if it contains a cross-label exact URL or HTML conflict, or an invalid URL. These rules precede and do not use detector or attack outcomes. The public-suffix setting matches the Step 10 overlap audit; an initial local run with a narrower setting found only 681 direct overlaps and was discarded before the corrected run. That initial run did not compute model or attack outcomes.

Remaining groups are assigned by the first 64 bits of SHA-256 of the fixed seed and group ID: below 0.6 is training, 0.6–0.8 development, and 0.8–1 held-out. Group IDs derive from stable class-file row ordinals, so the hash-pinned files and code reproduce the assignment. The row-level membership file stays in ignored `.runs/` and its SHA-256 is committed in the [aggregate](../data/manifests/step11_phish360_cohort_aggregate.json). Raw pages and URLs are not committed.

## Observed cohort counts

| Partition | Legitimate rows | Phishing rows | Total rows | Connected groups |
| --- | ---: | ---: | ---: | ---: |
| Training | 3,586 | 2,502 | 6,088 | 5,071 |
| Development | 1,205 | 689 | 1,894 | 1,667 |
| Held-out | 1,236 | 728 | 1,964 | 1,670 |
| Excluded | 389 | 413 | 802 | 286 |
| **All** | **6,416** | **4,332** | **10,748** | **8,694** |

The 798 direct CompPhish-overlap rows become **802 excluded rows** after connected-group expansion. The largest group has 148 rows. Seven groups contain both labels; that is not by itself an exact-content label conflict. No cross-label exact URL or HTML conflict was found. The retained cohort has 9,946 rows in 8,408 groups. The held-out partition is a reserved population, not an evaluated result.

## Reproduce and verify

Install the Step 10 `phish360-intake` optional dependencies, preserve the hash-pinned private archives, and run:

```sh
PYTHONPATH=src .venv/bin/python -m compphish_impl build-phish360-cohort \
  --config configs/phish360_cohort_v1.json \
  --intake-config configs/phish360_intake_v1.json \
  --legit .runs/step10-phish360/Phish360_legit.parquet \
  --phish .runs/step10-phish360/Phish360_phish.parquet \
  --poc-matrix /path/to/fyp-poc/data/processed/compphish_v4_feature_matrix.csv \
  --poc-html-zip /path/to/fyp-poc/data/raw/compphish_v4/All_HTML.zip \
  --output-dir .runs/step11-phish360-cohort-recheck
```

The output directory must not exist. Check that the aggregate and private membership SHA-256 match the committed record. The targeted synthetic test checks connected-group exclusion, group-atomic assignment, deterministic replay, aggregate privacy, and wrong-hash rejection. The real membership was independently read back for row counts, group isolation, and partition arithmetic.

## Decision and remaining gates

The cohort is large enough for a development pilot and contains separate held-out groups. It does **not** yet qualify for a confirmatory attack run. The public Parquet files lack per-row date and source-feed identifiers, so the claim is within-archive external validation only. A further development-only audit must check class shortcuts, normalized-template near duplicates, source-edit feasibility, detector operating points, all-start cue coverage, binary-only baseline headroom, and expected group-level precision. Failed gates mean an exploratory result and an appropriately narrower paper claim. No favorable held-out outcome may be assumed or opened at this stage.

**Next step:** implement the development-only Phish360 quality and edit-feasibility pilot using this fixed membership, then decide whether detector training and a later frozen attack protocol are justified.
