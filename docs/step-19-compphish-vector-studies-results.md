# Step 19 results: CompPhish matched cue studies on feature vectors

Status: run once on 23 December 2026 at commit `d6ce9fd`, under the [protocol](step-19-compphish-vector-studies-protocol.md) committed before the run. The [aggregate](../data/manifests/step19_compphish_vector_studies_aggregate.json) has SHA-256 `6ba39e279de10e49fbdeec19c42920e4301d2eac52588a4f531f394ce0074b29`. The command recounted all totals, paired differences and intervals from the saved traces of 2,347 starts. Those traces stay private.

**This is a rerun on partitions that were already opened, not a new confirmation.** The outcome is a verdict flip on a feature vector. No URL, HTML or page was edited.

## Primary results

One changed coordinate and five total binary queries, in percentage points:

| Contrast | Detector | Matched rows / groups | Difference | 97.5% interval | M only / other only |
| --- | --- | ---: | ---: | ---: | ---: |
| M-S | Logistic | 362 / 288 | **+46.13** | [39.39, 52.68] | 180 / 13 |
| M-S | Boosting | 324 / 252 | **+9.57** | [5.40, 13.98] | 34 / 3 |
| M-R | Logistic | 338 / 128 | **+30.18** | [17.19, 38.88] | 113 / 11 |
| M-R | Boosting | 361 / 124 | **+1.94** | [-3.06, 9.50] | 25 / 18 |

- The model-selected cue beats the first available cue for both detectors.
- Against a random cue it does so for logistic regression only. **For boosting the interval includes zero.** That is not evidence that the effect is absent.
- **Both M-R comparisons fail the check for 200 matched groups.** Logistic also fails the eight-point half-width limit (10.84); boosting passes it (6.28).

## Flip rates on matched starts (%)

| Study | Detector | Queries | V | S or F | R | M |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| First available | Logistic | 5 | 46.96 | 29.28 | | 75.41 |
| First available | Logistic | 10 | 87.85 | 83.98 | | 90.61 |
| First available | Logistic | 20, 40 | 98.62 | 98.62 | | 98.62 |
| First available | Boosting | 5 | 67.28 | 60.49 | | 70.06 |
| First available | Boosting | 10 | 80.86 | 80.56 | | 84.26 |
| First available | Boosting | 20, 40 | 89.51 | 89.51 | | 89.51 |
| Random distinct | Logistic | 5 | | 28.40 | 30.18 | 60.36 |
| Random distinct | Logistic | 10 | | 57.69 | 56.51 | 76.92 |
| Random distinct | Logistic | 20, 40 | | 98.52 | 98.52 | 98.52 |
| Random distinct | Boosting | 5 | | 41.27 | 45.15 | 47.09 |
| Random distinct | Boosting | 10 | | 95.29 | 94.74 | 95.84 |
| Random distinct | Boosting | 20, 40 | | 98.89 | 98.89 | 98.89 |

Only the five-query M-S and M-R contrasts are primary. The other cells are descriptive. The advantage comes from trying a useful coordinate early, and it is gone by 20 queries.

## Comparison with the paper

| Quantity | Paper | Step 19 |
| --- | ---: | ---: |
| M-S, logistic / boosting | 53.20 / 13.71 | 46.13 / 9.57 |
| M-R, logistic / boosting | 41.92 / 6.88 | 30.18 / 1.94 |
| Detected starts, first study | 589 / 759 | 589 / 759 |
| V rate, all starts, first study (%) | 49.07 / 68.38 | 49.07 / 68.38 |
| M-global rate, all starts, first study (%) | 92.70 / 74.57 | 92.70 / 74.57 |
| Coverage, first study (%) | 58.4 / 39.4 | 61.5 / 42.7 |
| Detected starts, second study | 484 / 511 | 488 / 511 |
| Test ROC-AUC, second study | 0.9016 / 0.9459 | 0.9016 / 0.9459 |
| Coverage, second study (%) | 40.9 / 42.7 | 69.3 / 70.6 |

**First study.** V and M-global do not use the family assignment, and their rates match the paper to the reported precision. This supports the candidate grammar, query counting and local diagnostic used here. The matched results depend on the family assignment, whose exact rule the paper does not give.

**Second study.** Coverage is about 28 points higher than in the paper. A different seeded family assignment alone would be expected to move it by only a few points, so the original eligibility rule was probably stricter than the paper's text describes. The logistic threshold also differs slightly (0.7516 against 0.7546). The two sets of M-R results therefore describe different matched populations. No rule was changed after seeing these results.

## Use in the paper

- Report the Step 19 values with the Step 19 rules, or say clearly which values come from the earlier records. The two sets should not be mixed in one table.
- Do not claim a boosting advantage over a random cue from this run.
- State the failed adequacy checks and the rerun status next to the M-R results.
