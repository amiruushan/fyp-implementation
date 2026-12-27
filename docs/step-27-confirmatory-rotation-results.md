# Step 27 results: the rotation effect is confirmed on reserved Phish360 pages

**All three main claims are supported.** On pages that no detector or attack had used, for boosting detectors that each see half the features, against an attacker with **one edited try**:

1. Rotating four detectors cut the attacker's success by **19.81 points**.
2. A truthful explanation from the active detector gave **12.98 points** back, about two thirds of the protection. The fixed rule allows the word **"undoes"**, but the protection is not removed completely.
3. An explanation computed from the whole pool gave **0.47 points** back, which is below the 5-point margin.

**The effect is narrow.** With two edited tries the answer is "no". With detectors that share more features (9 of 12) it is "unclear".

**Rotation is also not shown to be a good defence.** Its detectors find 36.2% of phishing pages, against 54.4% for one detector with all features. After one edited try, rotation still catches 8.99% of phishing pages and the single detector 7.19%. With the truthful explanation, rotation falls to 4.44%.

**Status: prospective.** The [plan](step-27-confirmatory-rotation-preregistration.md) was approved before any run. Settings and code were committed (`37f46e6`) before the rehearsal, and both runs used the same settings, code and library versions. The final test ran once, on 27 December 2026, on amiru's computer (commit `5cfea92`, 13 minutes). The plan was registered in this repository, not with an outside registry. All edits change feature vectors, not web pages.

## Main comparisons

Boosting, half the features each, two queries (the unedited page plus one edited try), 40 pools. The final test has 1,943 pages (717 phishing) in 1,660 groups. The pools' detectors found phishing pages in 422 groups. Intervals are 98.75%. The first resamples pools and page groups together, and the second is a t interval over the 40 pools. The rules need both.

| Comparison | Points | Pools and groups | Pools (t) | Rule | Result |
| --- | ---: | --- | --- | --- | --- |
| Protection from rotation, no cue | **19.81** | 15.67 to 23.93 | 15.74 to 23.87 | above 5 | claim 1 **supported** |
| Truthful cue gives back | **12.98** | 9.80 to 16.26 | 9.73 to 16.23 | above 5 | claim 2 **supported** |
| Truthful cue minus random cue | **15.24** | 11.71 to 18.85 | 11.66 to 18.82 | above 5 | claim 2 **supported** |
| Pool cue gives back | **0.47** | -0.42 to 1.49 | -0.40 to 1.34 | below 5 | claim 3 **supported** |
| Truthful cue's gain minus half the protection | **3.08** | 1.53 to 4.71 | 1.58 to 4.57 | above 0 | **"undoes"** allowed |

| Attacker, two queries | Attack success |
| --- | ---: |
| Single known detector, no cue | 94.58% |
| Single known detector, truthful cue | 94.54% |
| Rotation, no cue | 74.77% |
| Rotation, random cue | 72.51% |
| Rotation, pool cue | 75.24% |
| **Rotation, truthful cue** | **87.75%** |
| Rotation, told which detector is active | 92.02% |

Against a single known detector the same cue changes success by -0.04 points (-0.37 to 0.29). Success there is already near its maximum, so this says little about cues in general.

**The 40 pools differ a lot.** Protection ranges from 0.1 to 41.5 points and is above 5 in 35 pools. The cue's gain ranges from -0.1 to 34.2 (standard deviation 7.9) and is above 5 in 34 pools. Pools with more protection lose more to the cue (correlation 0.94, calculated after the run). The claims are about the average of such pools, not about every pool.

## Secondary claims

| Setting | Truthful cue gives back | Pools and groups | Pools (t) | Answer |
| --- | ---: | --- | --- | --- |
| 4. Nine of 12 features each, one edited try | 4.26 | 2.19 to 6.55 | 2.07 to 6.46 | **unclear** |
| 5. Half the features, two edited tries | 2.92 | 1.91 to 4.08 | 1.86 to 3.98 | **no** |

The paper therefore may not say that the effect passes the margin for more similar detectors, or for more than one edited try.

## Which defence catches more?

Share of **all** evaluated phishing pages still caught after one edited try. No claim was attached to this table. "Half", "nine" and "same" are the feature settings of the pools.

| Defence, boosting | Half | Nine | Same |
| --- | ---: | ---: | ---: |
| Rotation, no cue | 8.99% | 7.75% | 8.70% |
| Rotation, truthful cue | 4.44% | 5.98% | 8.79% |
| Rotation, pool cue | 8.83% | 7.83% | 9.20% |
| Average of the same four, no cue | 3.93% | 5.90% | 7.54% |
| Average of the same four, its own cue | 4.07% | 6.32% | 7.85% |

| Defence | Boosting | Logistic regression |
| --- | ---: | ---: |
| One full-feature detector, no cue | 7.19% (4.64 to 10.12) | 1.98% (0.62 to 4.06) |
| One full-feature detector, its own cue | 8.77% (6.05 to 11.76) | 2.17% (0.75 to 4.29) |

Intervals for the half-feature pools (pools and groups, then t):

| Defence | Pools and groups | Pools (t) |
| --- | --- | --- |
| Rotation, no cue | 6.91 to 11.21 | 7.66 to 10.31 |
| Rotation, truthful cue | 3.24 to 5.86 | 3.82 to 5.05 |
| Rotation, pool cue | 6.75 to 11.10 | 7.53 to 10.13 |
| Average, no cue | 2.23 to 6.21 | 2.58 to 5.28 |
| Average, its own cue | 2.29 to 6.49 | 2.60 to 5.55 |

- **Every defence here is weak.** None still catches 10% of phishing pages after one edited try by a trained attacker.
- Rotation without a cue catches slightly more than the single full-feature detector, but the intervals overlap and the difference was not tested.
- Rotation with the truthful cue has a lower estimate than the single full-feature detector. It loses its small advantage.
- Averaging the same half-feature detectors catches less than rotating them without a cue.

| Mean before any attack | Recall | False positives |
| --- | ---: | ---: |
| Boosting, half the features | 36.2% | 2.1% |
| Boosting, nine features | 43.7% | 2.4% |
| Boosting, same features | 52.4% | 2.9% |
| Boosting, average of four half-feature detectors | 47.1% | 2.7% |
| Boosting, one full-feature detector | 54.4% | 3.1% |
| Logistic regression, half the features | 29.9% | 1.5% |
| Logistic regression, one full-feature detector | 34.9% | 1.5% |

The 2% false positive target was set on the development part. Several detectors exceed it on the reserved pages, by different amounts.

## Descriptive results

| Setting, two queries | Protection | Truthful cue gives back | Pool cue gives back |
| --- | --- | --- | --- |
| Boosting, half | 19.81 (15.67 to 23.93) | 12.98 (9.80 to 16.26) | 0.47 (-0.42 to 1.49) |
| Boosting, nine | 10.16 (7.52 to 12.87) | 4.26 (2.19 to 6.55) | -0.15 (-0.84 to 0.67) |
| Boosting, same | 3.07 (2.24 to 4.04) | -0.18 (-0.87 to 0.55) | -0.94 (-1.64 to -0.27) |
| Logistic regression, half | 10.04 (6.44 to 13.96) | 6.50 (3.59 to 9.71) | -0.21 (-0.70 to 0.29) |
| Logistic regression, same | 1.08 (0.55 to 1.76) | -1.82 (-3.71 to -0.51) | -1.79 (-3.64 to -0.46) |

Intervals in this table resample pools and groups. For logistic regression with half the features, the effect points the same way, but the interval of the cue's gain includes 5.

| Queries, boosting, half | Protection | Truthful cue gives back | Pool cue gives back |
| ---: | ---: | ---: | ---: |
| 2 | 19.81 | 12.98 | 0.47 |
| 3 | 5.21 | 2.92 | -0.34 |
| 5 | 0.89 | 0.32 | -0.12 |
| 10 | 0.19 | 0.05 | -0.09 |

**Not all protection comes from hiding the detector.** Told which detector is active, the attacker is still 2.56 points below the single-detector case, because the learning pages are split across four detectors.

## The three tests side by side

Boosting, half the features, two queries.

| | CompPhish, Step 26 | Phish360 rehearsal | Phish360 final test |
| --- | ---: | ---: | ---: |
| Status | exploratory | exploratory | **prospective** |
| Pools | 5 | 40 | 40 |
| Protection | 31.55 | 16.14 | **19.81** |
| Truthful cue gives back | 24.25 | 11.45 | **12.98** |
| Truthful minus random cue | 25.76 | 13.86 | **15.24** |
| Pool cue gives back | -0.43 | 0.07 | **0.47** |
| Mean recall of the detectors | 51.3% | 38.6% | 36.2% |

The rehearsal met every condition of the opening rule, and gave the same answers for claims 4 ("unclear", 6.03) and 5 ("no", 2.50). The effect on Phish360 is about half as large as on CompPhish.

## Checks and deviations

- **No deviation in data, settings, code or rules.** The reserved pages were opened once. A marker now blocks a second opening.
- The computer's safety check stopped the final command before it started. It then ran once, after amiru's typed approval. Nothing had been opened in between.
- No reserved page was unreadable. The limit of 10 pages per group left 1,943 of the 2,058 reserved pages.
- Half-feature sets were redrawn when a detector had low recall or too few learning groups: 61 times for 42 of the 160 boosting detectors, and 326 times for 105 of the 160 logistic regression detectors. The pools therefore describe feature sets that pass these rules, not all feature sets.
- In the rehearsal, the logistic regression settings and its full-feature detector could not be built under these rules. In the final test, with more training pages, all settings were built.
- The final run's code, settings and library versions match the rehearsal's. Every pool average and t interval was recalculated from the saved pool values and matched. The committed aggregate is byte-identical to the file from the run (sha256 `42e0a371...badc`).

**What was read from the reserved pages before.** Steps 10, 11 and 13 read the whole archive for counts, duplicates and grouping. Step 12 read 1,658 of the 2,058 reserved pages, and computed the twelve features for 35 of them. No detector was trained or scored on them and no attack was run. They may be called "not used by any detector or attack before this test", never "never read".

## Limits

- Training and test pages come from the same archive, so this shows that the result holds for unseen page groups in a second dataset. It does not cover a later time or a live system.
- Only feature vectors were edited. Real page edits may behave differently.
- One rotation scheme, one kind of cue, one kind of attacker with 150 learning pages, and twelve features were tested.
- The pool cue was tested as one named feature. Whether it is useful to people was not measured.
- One team designed, ran and reported the study, and the plan was not registered outside this repository.
- Phish360 has no documented licence, so only totals are published.
- These pages are now used up. They cannot confirm anything else.

## What may and may not be said

| May be said | Must not be said |
| --- | --- |
| In a prospective test on reserved Phish360 pages, a truthful cue gave back 12.98 of the 19.81 points that rotating feature-diverse boosting detectors took from an attacker with one edited try | Truthful explanations are unsafe in general, or against a single detector |
| It undoes most of that protection on average | It removes all of it, or does so in every pool |
| A cue computed from the whole pool gave back less than 5 points in the same test | The pool cue is safe in general, or as useful to people |
| The effect was below 5 points with two edited tries, and unclear with nine of 12 features | The effect holds for longer attacks or for similar detectors |
| Rotation without a cue had a similar share of pages still caught to one full-feature detector | Rotation is recommended, or beats a single detector |

The aggregate is `data/manifests/step27_final_aggregate.json`, and the rehearsal's is `data/manifests/step27_rehearsal_aggregate.json`. Page-level records stay private in the ignored `.runs` folder.
