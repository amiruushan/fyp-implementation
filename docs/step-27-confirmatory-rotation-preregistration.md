# Step 27 preregistration (draft): a confirming test on new pages

**Status: draft for amiru's approval.** Nothing has been downloaded, opened or scored, and no code has been written. After approval the settings go into a pinned configuration, the code is tested on made-up data, and both are committed before the download.

## Question

On pages that no earlier step has used, does a truthful cue undo the protection of rotating feature-diverse detectors, and does a pool cue avoid that? [Step 26](step-26-detector-rotation-results.md) gave yes to both on CompPhish, but only as an exploratory result.

## Data

[PhreshPhish](https://huggingface.co/datasets/phreshphish/phreshphish) (paper: [arXiv 2507.10854](https://arxiv.org/abs/2507.10854)). The facts below come from its dataset card and paper, read on 27 December 2026 through stored copies, and must be checked again on the live page before the download.

- The licence is CC BY 4.0, with the request to use it only for anti-phishing research. The card mentions no login or access request.
- It holds 666,315 pages with address, HTML, label and date, collected from July 2024 to December 2025. Its authors removed test pages that are too similar to training pages.
- It is about 36.6 GB. Only some of its files are needed. A rough estimate is 1 to 5 GB.

| Part | Source | Pages | Use |
| --- | --- | ---: | --- |
| Training | Train split | 9,000 | Train the detectors |
| Development | Train split, other groups | 2,400 | Set thresholds, train the attacker |
| Evaluation | **Test split** | 2,400 | Final numbers, opened once |

- Each part has half phishing and half benign pages. Files are taken in a seeded random order until the counts are met, and pages are drawn at random from them.
- Groups are connected by registrable domain and identical HTML, as in Step 4. No group may be in two parts.
- Any page whose domain group or HTML also occurs in CompPhish is removed before sampling. Phish360 is not used or opened, so overlap with it is not checked. The report will say so.
- The same twelve features are extracted with the unchanged Step 4 code. A page that cannot be read is replaced by the next one in the random order, and the number is reported.

## What stays the same as Step 26

Pools of four, random halves of the features, the Step 5 settings, the 2% false positive target, the 30% recall floor, the attacker, 150 learning pages, 20 draws, the changes (their sizes are set on the new training part), all arms, two queries as the main limit, and boosting as the main detector.

## What changes, and why

| Change | Reason |
| --- | --- |
| 20 pools, not 5 | The five pools of Step 26 differed a lot (3 to 40 points) |
| Intervals resample **pools and groups** together, 10,000 times | The result should hold for new pools of this kind, not only for these |
| "Yes" needs the whole interval above 5 points | A stricter rule than Step 26, where the lower end only had to be above zero |
| A second pool type, 9 of 12 features each (descriptive) | Shows how the effect falls when detectors are more alike |

## Fixed rules

Boosting, two queries, 98.75% intervals (four comparisons).

| Claim | Supported only if |
| --- | --- |
| 1. Rotation protects | Single minus rotation, no cue: the interval is above 5 |
| 2. A truthful cue undoes it | Claim 1 holds, and the cue's gain **and** its gain over a random cue have intervals above 5 |
| 3. The pool cue does not | Claim 1 holds, and the pool cue's gain has an interval below 5 |

- Claim 2 is **refuted** if claim 1 holds and the interval of the cue's gain lies below 5. Anything else is inconclusive and is reported as such.
- If claim 1 fails, claims 2 and 3 are not judged.
- Logistic regression, same-feature pools, 9-feature pools and other query limits are descriptive.

**Can it give a clear answer?** In Step 26 the cue's gain varied between pools with a standard deviation of about 14 points around a mean of about 25. With 20 pools the interval would reach about 8 points to each side, so an effect of the same size would pass. An effect below about 13 points would probably be inconclusive. This is a rough estimate from five pools.

## Order of work

1. amiru approves this plan. Changes are made now, not later.
2. The configuration, code and made-up-data tests are committed.
3. The files are downloaded and the parts are built. Only counts, feature availability and detector recall on **development** are looked at. If fewer than 200 groups, or a detector pool, fails its minimum, the study stops.
4. One run on the evaluation part. No second run, no changed setting.
5. All results are reported, whatever they show.

## Limits that will remain

Pages are edited as feature vectors, not as real pages. One team designs, runs and reports the study. The test covers one rotation scheme and one kind of attacker.
