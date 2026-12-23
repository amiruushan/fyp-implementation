# Step 19 protocol: CompPhish matched cue studies on feature vectors

**Written before any Step 19 run on the dataset.** The code has only been run on synthetic data. The config is `configs/compphish_vector_studies_v1.json`, and the code refuses any other version of it.

## Purpose and status

The paper's two headline comparisons had no experiment code in this repository. Step 19 supplies it:

- **First-available study (M-S).** Among detected phishing starts, does a model-selected cue give more prediction flips than the first available cue of the same feature family?
- **Random-distinct study (M-R).** The same question against a seeded random cue that always differs from M, on detectors refitted under the newer group split. The first available cue (F) is a secondary comparator.

Both evaluation partitions were opened by earlier work, and the comparisons follow a design whose results were already known. A run is therefore a **rerun**, not a new confirmation. Its numbers will be reported whatever their size or direction. The outcome is a flip of a detector's verdict on a feature vector. No URL, HTML or page is edited, and Phish360 is not read.

## Design

| Item | First-available study | Random-distinct study |
| --- | --- | --- |
| Split | Original; final partition evaluated (2,303 rows) | Newer; test partition evaluated (1,842 rows) |
| Detectors | Step 5 logistic and boosting models and thresholds, checked by hash | Refitted on 8,108 rows with C=10, or depth 3 and 200 trees; threshold at 2% empirical benign FPR on 5,405 development rows |
| Arms on matched starts | V, S, M | F, R, M |
| Matched start | S exists and a different same-family feature qualifies as M | M exists and the family has another available feature |
| Primary contrast | M-S | M-R |
| Bootstrap seed, logistic / boosting | 20261123 / 20261124 | 20261123 / 20261123 |

**M.** Within the assigned family, M is the feature with the largest score reduction when its value is replaced by the training median (numeric) or mode (binary). The value must differ from that reference and the reduction must exceed 1e-12. Ties follow registry order. In the first study S is excluded from the pool.

**Candidates.** Numeric features take the training 5th and 95th percentiles, low then high, rounded inward for integers. Binary features are toggled. Values equal to the original are dropped. Every candidate starts from the original vector.

**Search.** One-coordinate candidates come first, then larger combinations. Within each size, combinations containing the cue come first and the rest follow registry order. The initial positive verdict is query one. The search sees only binary verdicts and stops at the first negative one. The primary cell is one changed coordinate and five total queries. The grid of 1 to 5 coordinates by 5, 10, 20 and 40 queries is descriptive.

**Interval.** Whole connected groups are resampled 10,000 times. The interval runs from the 1.25th to the 98.75th percentile of the row-weighted paired difference, which gives 97.5% per detector.

**Adequacy, second study.** At least 200 matched groups and an interval half-width of at most eight points. A failed check is reported, not repaired.

## Choices the paper does not specify

These were fixed here before any run:

1. The family is `sha256("seed:serial") mod 4` over alphabetically sorted family names, the same form as Step 6. The first study's family seed is 20261123, because the paper does not give one.
2. The random cue uses a Python generator seeded by `sha256("seed:random_cue:serial")`.
3. A feature is **available** when it has at least one candidate value different from the original. Step 4 checked all stored values against the archived source, so each available feature also states a true fact.
4. The refitted detectors use random seed 20261121, as in Step 5.

Choices 1 and 2 decide which starts are matched. **The matched rows will therefore probably differ from the 344/299 and 198/218 rows in the paper, and so will the estimates.** A difference would not by itself show an error in either set of results.

## Running

Commit first: the command refuses a modified checkout. The output directory must not exist.

```sh
.venv/bin/compphish-fyp run-vector-studies \
  --config configs/compphish_vector_studies_v1.json \
  --matrix /path/to/compphish_v4_feature_matrix.csv \
  --registry /path/to/compphish_v4_feature_registry.json \
  --newer-split /path/to/compphish_v4_random_cue_splits.csv \
  --step05-aggregate data/manifests/step05_detector_baselines_aggregate.json \
  --step05-model-dir .runs/step05-train-verified/models \
  --output-dir .runs/step19-vector-studies
```

The inputs are read, never written. The command saves an aggregate without row identifiers, plus private traces and refitted models that stay in the ignored output directory. The traces hold every one-coordinate query, so the paired results and intervals can be recounted later. Before finishing, the command reads the saved traces back and recounts the arm totals, paired differences and intervals with separate code.
