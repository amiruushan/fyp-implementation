# Step 27 preregistration (draft): a confirming test on new pages

**Status: draft for amiru's approval.** Nothing has been downloaded, opened or scored, and no code has been written. After approval the settings go into a pinned configuration, the code is tested on made-up data, and both are committed before the download.

## Question

On pages that no earlier step has used, does a truthful cue weaken the protection of rotating feature-diverse detectors against an attacker with **one edited try**, and does a pool cue avoid that? [Step 26](step-26-detector-rotation-results.md) gave yes to both on CompPhish, but only as an exploratory result.

The limit of two queries in this plan means the unedited page plus one edited try.

## The attack

- The defender draws one of four detectors at random for each **sender** and keeps it for that sender. Redrawing for every query would let an attacker resend one page until a detector misses it. Tying the choice to the page would let an edit change the detector.
- The attacker knows that a pool exists, but not which detector is active. The verdict and the cue on the unedited page come from the active detector. The attacker then has one edited try.
- The 150 learning pages are sent by separate senders, so each has its own randomly drawn detector.

Splitting features between classifiers and picking one at random is a published defence (see the [prior-art check](step-26-prior-art-check.md)). It is studied here, not recommended.

## Data

[PhreshPhish](https://huggingface.co/datasets/phreshphish/phreshphish) (paper: [arXiv 2507.10854](https://arxiv.org/abs/2507.10854)). The facts below come from its dataset card and paper, read on 27 December 2026 through stored copies (the newest is from 16 December). The live page could not be reached from the working environment. **Licence and access must be checked on the live page on the day of the download, and the download is cancelled if either has changed.**

- The licence is CC BY 4.0, with the request to use it only for anti-phishing research. The card mentions no login or access request.
- It holds 666,315 pages with address, HTML, label and date, collected from July 2024 to December 2025. Its authors removed test pages that are too similar to training pages.
- It is about 36.6 GB. Only some of its files are needed. A rough estimate is 1 to 5 GB.

| Part | Source | Pages | Use |
| --- | --- | ---: | --- |
| Training | Train split | 9,000 | Train the detectors |
| Development | Train split, other groups | 2,400 | Set thresholds, train the attacker |
| Evaluation | **Test split** | 2,400 | Final numbers, opened once |

- Each part has half phishing and half benign pages. Files are taken in a seeded random order until the counts are met, and pages are drawn at random from them.
- Groups follow the Step 4 rule: pages are connected if they share a registrable domain or a **normalised HTML template**. No group may be in two parts, and each part takes **at most 10 pages per group**, so that one large hosting site cannot dominate.
- Any page that shares a registrable domain or normalised template with CompPhish is removed before sampling. Phish360 is not used or opened, so overlap with it is not checked. The report will say so.
- The same twelve features are extracted with the unchanged Step 4 code. A page that cannot be read is replaced by the next one in the random order, and the number is reported.

## What stays the same as Step 26

Pools of four, random halves of the features, the Step 5 settings, the 2% false positive target, the 30% recall floor, the attacker, 150 learning pages, 20 draws, the changes (their sizes are set on the new training part), all arms, two queries as the main limit, and boosting as the main detector.

## What changes, and why

| Change | Reason |
| --- | --- |
| 20 pools, not 5 | The five pools of Step 26 differed a lot (3 to 40 points) |
| Two intervals: resampling **pools and groups** together 10,000 times, and a t interval over the 20 pool averages | The result should hold for new pools of this kind. Resampling only 20 pools is slightly too narrow on its own |
| "Yes" needs **both** whole intervals above 5 points | A stricter rule than Step 26, where the lower end only had to be above zero |
| A second pool type, 9 of 12 features each | Shows how the effect falls when detectors are more alike |
| Two comparison detectors: the **average** of the same four detectors, and one full-feature detector trained on all training pages | A defender could use these instead of rotating |

## Fixed rules

All intervals are 98.75%. "Above 5" and "below 5" mean that both intervals lie fully on that side.

**Main claims:** boosting, half the features each, one edited try.

| Claim | Supported only if |
| --- | --- |
| 1. Rotation protects | Single minus rotation, no cue, is above 5 |
| 2. A truthful cue weakens that protection | Claim 1 holds, and the cue's gain **and** its gain over a random cue are above 5 |
| 3. The pool cue does not | Claim 1 holds, and the pool cue's gain is below 5 |

- Claim 2 is **refuted** if claim 1 holds and the cue's gain is below 5. Anything else is inconclusive.
- If claim 1 fails, claims 2 and 3 are not judged.
- The word **"undoes"** may be used only if claim 2 holds and the cue's gain minus half of the protection has both intervals above zero. Otherwise the word is "weakens".

**Secondary claims:** how far the result reaches. Each is judged by the cue's gain with the same rule: above 5 is "yes", below 5 is "no", anything else is "unclear".

| Setting | What it decides |
| --- | --- |
| 4. Detectors with 9 of 12 features, one edited try | Whether the paper may speak of rotation beyond very different detectors |
| 5. Half the features, two edited tries (three queries) | Whether the paper may speak of more than one try |

Step 26 suggests that claim 5 will be "unclear" or "no" (5.01 points on CompPhish). The secondary claims are reported whatever they show, and they cannot rescue a failed main claim.

**Which defence catches more?** For each defence below, the report gives the share of **all** evaluated phishing pages still caught after one edited try, with both intervals where there are 20 pools:

- rotation with no cue, the truthful cue and the pool cue,
- the average of the same four detectors, with and without its own truthful cue,
- one full-feature detector, with and without its own truthful cue.

Each uses its own 2% false positive threshold and an attacker trained on that defence with 150 pages. No claim is attached. If averaging or the single full detector catches more than rotation, the report says so in its summary. (The pool cue names the same feature as the truthful cue of the averaged detector, up to ties.)

**Descriptive only:** logistic regression, same-feature pools, all other query limits and the arm that knows the active detector. The last one shows how much of the protection comes from hiding the detector and how much from splitting the learning pages across four detectors.

**Can it give a clear answer?** In Step 26 the cue's gain varied between pools with a standard deviation of about 14 points around a mean of about 25. With 20 pools the interval would reach about 8 to 9 points to each side, so an effect of the same size would pass. A separate check on made-up numbers put the chance of a clear yes above 99% for an effect like Step 26's, and about 72% for one half that size. These are rough estimates from five pools.

## Order of work

1. amiru approves this plan. Changes are made now, not later.
2. The configuration, code and made-up-data tests are committed.
3. The files are downloaded and the parts are built. Only counts, feature availability and detector recall on **development** are looked at. If fewer than 200 groups, or a detector pool, fails its minimum, the study stops.
4. One run on the evaluation part. No second run, no changed setting.
5. All results are reported, whatever they show.

## Limits that will remain

Pages are edited as feature vectors, not as real pages. One team designs, runs and reports the study. The test covers one rotation scheme and one kind of attacker. What the less specific pool cue costs users is not measured.
