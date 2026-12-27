# Step 26 results: truthful explanations undo detector rotation

**Answer under the fixed rule: yes, for detectors that use different features.** Switching between four boosting detectors cut the attacker's success at two queries by 31.55 points. A truthful explanation gave 24.25 of them back. A random explanation gave nothing back, and neither did the pool cue. **When the detectors shared the same features, switching gave little protection, so there was nothing to undo.**

**Status: exploratory.** The [protocol](step-26-detector-rotation-protocol.md), configuration and code were committed first (`3dfe2bd`), and the study ran once, on 27 December 2026, on amiru's computer. The pages had been opened by earlier steps. There were no deviations from the protocol. All edits change feature vectors, not web pages. Phish360 was not used.

The recount replayed every saved order (6.6 million over the four settings) and passed.

## Main comparisons

Boosting, detectors with different features, two queries. 11,086 page and detector pairs from 642 groups. Intervals are 98.75% and resample groups. The margin is 5 points.

| Comparison | Points | Interval | Label |
| --- | ---: | --- | --- |
| Protection from switching (single minus rotation, no cue) | **31.55** | 29.51 to 34.00 | positive |
| What the truthful cue gives back | **24.25** | 22.97 to 25.57 | positive |
| Truthful cue minus random cue | **25.76** | 24.51 to 27.06 | positive |
| What the pool cue gives back (the repair) | **-0.43** | -0.73 to -0.13 | no material effect |

The same cue against a single known detector adds 0.22 points (0.10 to 0.35). That agrees with Step 20: against one fixed detector, a trained attacker has no use for it.

Attack success at two queries, in percent:

| Attacker | Boosting | Logistic regression |
| --- | ---: | ---: |
| Single detector, no cue | 97.83 | 98.70 |
| Single detector, truthful cue | 98.05 | 98.75 |
| Rotation, no cue | 66.27 | 86.60 |
| Rotation, random cue | 64.76 | 86.40 |
| Rotation, pool cue | 65.85 | 86.54 |
| **Rotation, truthful cue** | **90.52** | **95.41** |
| Rotation, told which detector is active | 94.44 | 97.64 |

## Other settings (descriptive)

| Setting, two queries | Protection from switching | Truthful cue gives back | Pool cue gives back |
| --- | --- | --- | --- |
| Boosting, different features | 31.55 (29.51 to 34.00) | 24.25 (22.97 to 25.57) | -0.43 (-0.73 to -0.13) |
| Logistic regression, different features | 12.10 (11.13 to 13.05) | 8.81 (7.93 to 9.63) | -0.06 (-0.20 to 0.07) |
| Boosting, same features | 3.18 (2.57 to 3.80) | -0.11 (-0.42 to 0.22) | -0.45 (-0.85 to -0.07) |
| Logistic regression, same features | 0.59 (0.22 to 1.04) | -0.14 (-0.24 to -0.04) | -0.12 (-0.22 to -0.03) |

**More queries** (different features):

| Queries | Boosting: protection | Boosting: cue gives back | Logistic: protection | Logistic: cue gives back |
| --- | ---: | ---: | ---: | ---: |
| 2 | 31.55 | 24.25 | 12.10 | 8.81 |
| 3 | 7.61 | 5.01 | 0.99 | 0.31 |
| 5 | 1.88 | 1.09 | 0.31 | 0.19 |
| 10 | 0.41 | 0.17 | 0.30 | 0.24 |

At 20 queries, all boosting arms reach the best possible rate and the differences are zero.

**The five pools differ a lot.** The intervals above do not cover this.

| Pool | Boosting: protection | Boosting: cue gives back | Logistic: protection | Logistic: cue gives back |
| --- | ---: | ---: | ---: | ---: |
| 1 | 47.75 | 40.18 | 17.00 | 8.49 |
| 2 | 36.12 | 26.27 | 20.69 | 16.00 |
| 3 | 26.96 | 19.92 | 17.48 | 15.33 |
| 4 | 10.41 | 3.40 | 0.43 | 0.32 |
| 5 | 37.82 | 32.86 | 2.69 | 2.75 |

**The fully informed attacker of the proposition**, with one try, boosting, different features, mean of five pools: the cue raises success from 75.1% to 98.1%, a gain of 23.0 points. The total variation bound is 47.8 and the information bound 61.0, so the bounds hold but are loose. The pool cue's gain is exactly zero, as the proposition says.

## What switching costs

| | Mean recall | Mean false positives |
| --- | ---: | ---: |
| Boosting, different features | 51.3% | 1.9% |
| Boosting, same features | 69.4% | 2.0% |
| Logistic regression, different features | 40.0% | 2.4% |
| Logistic regression, same features | 56.4% | 2.1% |

Detectors on half the features miss more pages, so this study does not recommend rotation. A calculation made after seeing the results multiplies recall by the share of attacks that fail within two queries. It gives the share of phishing pages still caught under attack, with no cue unless stated:

| | Boosting | Logistic regression |
| --- | ---: | ---: |
| One known detector with all features (trained on half of the training groups) | 8.0% | 1.8% |
| Rotation, different features | 17.3% | 5.4% |
| The same rotation, with the truthful cue | 4.9% | 1.8% |

So in this test the truthful explanation removed the advantage of rotation over one known full-feature detector.

**The pool cue is less specific.** It is also true for the active detector on 59.4% of pairs (boosting) and 74.5% (logistic regression) when features differ. It must therefore be worded as a statement about the system, not about the detector that decided.

## Limits

- The pages are not new. A confirming test needs data no step has used.
- The effect needs detectors that differ. It is large only at two queries, which means the unedited page plus **one edited try**.
- Not all of the protection comes from hiding the detector. Told which detector is active, the attacker still stays 3.4 points below the single-detector case, because the 150 learning pages are split across four detectors.
- Rotation was not compared with averaging the same four detectors, which a defender could do instead. Step 27 plans this.
- Success against a single detector is already near its maximum, so the 0.22-point gain there leaves little room and says little about cues in general.
- There are only five pools per setting, and they vary widely.
- Pages are edited as feature vectors. Whether real page edits behave the same way is not tested here.
- Only one rotation scheme, one kind of cue and one kind of attacker were tested.
- The pool cue is tested against an attacker trained with it, but only as a single named feature. A cue that adds sizes or directions could leak more.

## What may and may not be said

| May be said | Must not be said |
| --- | --- |
| In an exploratory test on CompPhish feature vectors, a truthful cue gave back 24.25 of the 31.55 points that rotating feature-diverse detectors took from a two-query attacker | Truthful explanations are unsafe in general, or for a single detector |
| A cue computed from the whole pool gave no material gain in the same test | The pool cue is proven safe, or equally informative for users |
| Switching between detectors with the same features gave little protection here | Rotation is a good or a bad defence in general |
| The gain of a fully informed attacker is limited by what the explanation reveals about the hidden detector | The inequality itself is a new mathematical result |

The aggregate is `data/manifests/step26_detector_rotation_aggregate.json`. Saved orders stay private in the ignored `.runs` folder.
