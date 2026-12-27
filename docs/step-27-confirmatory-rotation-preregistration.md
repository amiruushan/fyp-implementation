# Step 27 preregistration (draft): a confirming test on new pages

**Status: approved by amiru on 27 December 2026, before any run.** It replaced a draft for PhreshPhish pages (commit `76b7216`), because amiru chose the reserved Phish360 pages instead of a new download.

**The reserved pages can be opened only once.** The plan therefore has two parts. A full rehearsal on Phish360 pages that are already open comes first, and the reserved pages are opened only if it passes fixed conditions.

## Question

On Phish360 pages that no detector or attack has ever touched, does a truthful cue weaken the protection of rotating feature-diverse detectors against an attacker with **one edited try**, and does a pool cue avoid that? [Step 26](step-26-detector-rotation-results.md) gave yes to both on CompPhish, but only as an exploratory result. Phish360 is a different dataset, and Step 26 did not use it.

The limit of two queries in this plan means the unedited page plus one edited try.

## The attack

- The defender draws one of four detectors at random for each **sender** and keeps it for that sender. Redrawing for every query would let an attacker resend one page until a detector misses it. Tying the choice to the page would let an edit change the detector.
- The attacker knows that a pool exists, but not which detector is active. The verdict and the cue on the unedited page come from the active detector. The attacker then has one edited try.
- The 150 learning pages are sent by separate senders, so each has its own randomly drawn detector.

Splitting features between classifiers and picking one at random is a published defence (see the [prior-art check](step-26-prior-art-check.md)). It is studied here, not recommended.

## Data

Phish360, with the Step 13 membership and its connected groups. All files are already on amiru's Mac.

| Part | Pages (phishing) | Groups | Use in the final test | Use in the rehearsal |
| --- | ---: | ---: | --- | --- |
| Training | 6,014 (2,398) | 4,991 | Train the detectors, set the sizes of the changes | 75% of groups: the same. 25%: thresholds and attacker learning |
| Development | 1,859 (682) | 1,606 | Thresholds and attacker learning | Evaluation |
| **Reserved** | **2,058 (832)** | **1,660** | **Evaluation, once** | Not used |

- The twelve features are those of Step 4, computed with the same code. Label-coded fields such as `folder_name` are never read.
- Groups are those of Step 13: pages that share a registrable domain, a normalised HTML template, or nearly the same visible text. Pages that share a domain or template with CompPhish were already excluded.
- Each part uses at most 10 pages per group, drawn at random, so that one large site cannot dominate.
- Detector settings come from Step 14 (boosting: depth 3, 200 trees; logistic regression: C = 10). They were chosen on the training and development parts.

### What has already been read from the reserved pages

| Step | What was read |
| --- | --- |
| 10 | Addresses, labels and HTML of the whole archive, for counts, sizes, duplicates and overlap with CompPhish |
| 11 | Addresses, labels and HTML templates of the whole archive, to form groups |
| 12 | **Pages in the training and development parts of the older Step 11 split.** Step 13 drew a new split, so many of these pages are now in the reserved part (about 80% is expected). Step 12 computed page sizes, address schemes and text similarity. For 200 sampled development pages it also computed the twelve features before and after four harmless edits, and published only counts of changed features |
| 13 | Visible text of the whole archive, to join similar pages and set the present membership |

**No detector was trained on these pages, none was scored on them, and no attack was run on them.** The paper may say that. It must not say that the pages were never read. The exact number of reserved pages that Step 12 read will be counted from the membership files alone and reported.

### Earlier conditions for opening the reserved part

| Earlier condition | Met? | Why this test may still go on |
| --- | --- | --- |
| Step 15 and 18: at least 5 points of room for a cue beyond the trained attacker, for source edits against one detector. It was 1.08 | **No** | Those steps ask whether a cue helps against one known detector. This is a different question, and the rehearsal checks room for it. Step 15 allows a later protocol with a justified new question on unexposed pages |
| Step 21: a labelled result from experiment C | **No**, it stopped early | Experiment C studied source edits against one detector. This test does not use or repair it |
| Step 18: documented licence, sources and collection dates | **No**. The authors offer the data for academic use, and no licence, page source or date was found | The claim is limited to this archive. Only totals are published |
| Step 18: at least 200 groups, and intervals of at most 8 points to each side | Checked in the rehearsal | Required below |
| Step 14: detectors reach 50% recall | Half-feature detectors will not (Step 14: 55% with all features) | Rotation is studied with the detectors it needs. The cost in recall is reported |

Opening these pages for this test **uses them up**. The older questions about source edits can no longer be confirmed on them.

## What stays the same as Step 26

Pools of four, random halves of the features, the Step 5 settings, the 2% false positive target, the 30% recall floor, the attacker, 150 learning pages, 20 draws, the changes (their sizes are set on the Phish360 training part), all arms, two queries as the main limit, and boosting as the main detector.

## What changes, and why

| Change | Reason |
| --- | --- |
| 40 pools, not 5 | The five pools of Step 26 differed a lot (3 to 40 points). More pools make a clear answer more likely and need only more computing time |
| A feature set is also redrawn if its detector finds fewer than 150 phishing groups on the learning part | Phish360 is smaller, and the attacker needs 150 learning pages from different groups. Redraws are reported |
| Two intervals: resampling **pools and groups** together 10,000 times, and a t interval over the 40 pool averages | The result should hold for new pools of this kind. Resampling pools alone is slightly too narrow |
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

**Which defence catches more?** For each defence below, the report gives the share of **all** evaluated phishing pages still caught after one edited try, with both intervals where there are 40 pools:

- rotation with no cue, the truthful cue and the pool cue,
- the average of the same four detectors, with and without its own truthful cue,
- one full-feature detector, with and without its own truthful cue.

Each uses its own 2% false positive threshold and an attacker trained on that defence with 150 pages. No claim is attached. If averaging or the single full detector catches more than rotation, the report says so in its summary. (The pool cue names the same feature as the truthful cue of the averaged detector, up to ties.)

**Descriptive only:** logistic regression, same-feature pools, all other query limits and the arm that knows the active detector. The last one shows how much of the protection comes from hiding the detector and how much from splitting the learning pages across four detectors.

## Rehearsal, and the rule for opening the reserved pages

The rehearsal runs the complete study on open pages, with its own pool seeds. It uses the same code, settings and rules as the final test. The reserved pages are opened **only if all of these hold for boosting** with half the features and one edited try:

1. All pools can be built under the recall and learning-page rules, and at least 200 evaluated phishing groups are detected.
2. Claims 1 and 2 are supported.
3. The interval of the cue's gain reaches at most 8 points to each side.

If any fails, the reserved pages stay closed, and the rehearsal is reported as an exploratory result on its own. Nothing may be changed between the rehearsal and the final test. The rehearsal cannot confirm anything, because its pages were used in earlier steps.

**Can the final test give a clear answer?** Probably yes, if the effect resembles Step 26. These are estimates from open data only:

- **Pages:** full-feature boosting detected 376 of 682 development phishing pages, in 307 groups. Half-feature detectors will detect fewer, perhaps 250 to 330 of the 832 reserved pages each. Together, the detectors of the pools should cover well over 200 groups.
- **Precision:** the spread between pools matters more than the number of pages. The chances below come from made-up numbers with 40 pools and the t interval, for one comparison.

| True average gain from the cue | Spread between pools | Chance of a clear "yes" | Chance of a clear "no" |
| --- | ---: | ---: | ---: |
| 24.5 points (as in Step 26) | 14 | over 99% | 0% |
| 12.5 points | 10 | about 97% | 0% |
| 8.6 points (as in logistic regression) | 7 | about 69% | 0% |
| 1 point | 4 | 0% | about 99% |

The main unknown is whether rotation protects at all on Phish360. The rehearsal answers that without using up the reserved pages.

## Order of work

1. amiru approves this plan. It is not changed afterwards.
2. The configuration, code and made-up-data tests are committed.
3. **Rehearsal**, once, on open pages. Its totals are committed.
4. If the opening rule holds, the **final test** runs once on the reserved pages. If not, the study stops here.
5. All results are reported, whatever they show. There is no second run.

## Details the code had to settle

These were written with the code, before any run. They change no rule above.

- **Average over pools.** Each reported gain is the plain mean of the 40 pool averages. Both intervals describe that mean. Inside a pool, every pair of a page and a detector that finds it has equal weight, as in Step 26.
- **Too few learning pages.** When random service leaves fewer than 150 detected groups for the attacker, the service is drawn again. The count is reported.
- **Averaged and full detector.** They need 150 learning groups but have no recall floor, because they are not part of a pool.
- **Reaches at most 8 points** means that no end of either interval is more than 8 points from the estimate.
- **A setting that cannot be built** under the recall and learning-page rules is reported as such and never replaced. If this is the main setting, the rehearsal fails. Only its own claim is lost if it is another setting. Logistic regression is the most likely case, because it finds only 37.5% of Phish360 development phishing pages even with all features.
- **Unreadable reserved pages** are left out and counted. No other page can replace them.
- **Guards.** The rehearsal command has no option for the page archives or the membership file. It reads only the Step 14 feature file, which holds training and development pages, and stops if any other page is in it. The final command stops unless a committed rehearsal passed with the same settings, code and libraries, and it leaves a mark that prevents a second opening.

## Limits that will remain

The reserved pages come from the same archive as the training pages, so the test shows that the result holds for unseen page groups in another dataset, not for a later time or a live system. Pages are edited as feature vectors, not as real pages. One team designs, runs and reports the study. The test covers one rotation scheme and one kind of attacker. What the less specific pool cue costs users is not measured.

## Commands

The rehearsal reads one private file, which holds open pages only:

```bash
PYTHONPATH=src OMP_NUM_THREADS=1 .venv/bin/python -m compphish_impl.rotation_confirmation rehearsal \
  --config configs/rotation_confirmation_v1.json \
  --candidate-grammar configs/compphish_vector_studies_v1.json \
  --training-config configs/phish360_detector_training_v1.json \
  --features .runs/step14-phish360-detectors-clean/private_train_dev_features.jsonl \
  --output-dir .runs/step27-rehearsal
```

The count of reserved pages that Step 12 read uses the two membership files and opens no page:

```bash
PYTHONPATH=src .venv/bin/python -m compphish_impl.rotation_confirmation count-earlier-reads \
  --older-membership .runs/step11-phish360-cohort-v2/private_membership.jsonl \
  --membership .runs/step13-phish360-regroup-v2/private_membership.jsonl \
  --pilot-config configs/phish360_dev_pilot_v1.json
```

Only after a committed rehearsal that passed:

```bash
PYTHONPATH=src OMP_NUM_THREADS=1 .venv/bin/python -m compphish_impl.rotation_confirmation final \
  --config configs/rotation_confirmation_v1.json \
  --candidate-grammar configs/compphish_vector_studies_v1.json \
  --training-config configs/phish360_detector_training_v1.json \
  --features .runs/step14-phish360-detectors-clean/private_train_dev_features.jsonl \
  --membership .runs/step13-phish360-regroup-v2/private_membership.jsonl \
  --legit .runs/step10-phish360/Phish360_legit.parquet \
  --phish .runs/step10-phish360/Phish360_phish.parquet \
  --rehearsal data/manifests/step27_rehearsal_aggregate.json \
  --output-dir .runs/step27-final
```
