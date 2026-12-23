# Step 21 protocol: a verdict-trained attacker on edited Phish360 pages

**Written before any Step 21 run on the dataset.** The code has only been run on synthetic pages. The settings are in `configs/phish360_cue_aware_source_v1.json` and `configs/phish360_source_edits_v1.json`, and the code refuses other versions of them.

## Question and status

On edited page source, does the model-selected cue help an attacker who has already learned from the detector's verdicts? This is Experiment C.

- The training and development partitions were opened by earlier work, so **the result is exploratory**.
- **No held-out page is parsed, scored or used.** That needs a separate approval. All phishing pages share one source file, so the code streams through it and discards every page that was not selected, as in Step 15.
- Pages are never requested, opened in a browser or tested for function. A flip does not show that an edited page works.

## Two stages

**1. Design, on training pages only.** The training groups are split by a hash. Three quarters refit the detectors. The other quarter, which the detectors never see, has three uses:

- Its benign pages set each detector's threshold, at a 2% false-positive target. Step 14 used development pages for this, which would now touch the evaluated partition.
- Its benign URLs supply the 12 most common path words, counted once per group, for the edits.
- Its detected phishing pages are where the attacker learns, and where the room for an effect is estimated.

**The design passes only if all of these hold for the main detector:**

| Check | Minimum |
| --- | --- |
| Room: perfect hint minus trained attacker without a cue, at five queries | 10 points |
| Pages with a cue | 50% |
| Detected groups to learn from | 250 |
| Trained attacker against the fixed order, under cross-validation | Higher |

The edit list may be revised at most twice at this stage, and every version is reported. If it still fails, Experiment C stops there.

**2. Evaluation, on the development partition, once.** The command needs a committed design that passed, with unchanged inputs and detectors. There is no second attempt.

## Detectors

The three Step 14 families are refitted with the settings already selected there. **The URL-character detector is the main one.** A secondary detector with fewer than 250 detected learning groups is skipped, and this is reported.

## Edits

Version 1 has 59 candidates: 21 single edits and 38 pairs of different kinds.

| Kind | Single edits |
| --- | --- |
| Path | Append 1, 1, 1, 2, 3 or 5 words |
| Query | Append 1, 1, 1, 2, 3 or 5 new keys |
| Fragment | Append 1 or 3 words, if there is no fragment |
| Image | Add 1, 3, 10 or 30 hidden one-pixel images |
| Form | Add 1 or 3 empty hidden forms |
| Title | Fill in a missing or generic title |

The scheme, domain and existing URL text stay fixed, and no script is changed. All twelve features are extracted again for every edit. Pages with no safe edit stay in the analysis.

### Revision 1 of the edit list, before any development page was used

[Version 1](../data/manifests/step21_design_v1_aggregate.json) failed the room check with **0.0 points**. One stacked edit, five query keys plus 30 hidden images, flipped all 180 reachable learning pages (of 487) and lowered the score most on every page. An attacker only has to learn that one edit.

Version 2 (`configs/phish360_source_edits_v2.json`) removes stacked edits and size ladders, so that no edit wins only by being larger:

- 12 path, 12 query and 12 fragment edits, each with five different words from a fixed list of 60 common website section names.
- 5 or 30 hidden images, 5 hidden forms, and the title edit. This makes 40 edits.

A first attempt at version 2 asked for the 60 most common benign path words. It stopped before any detector was fitted or any edit was made, because only 15 words appear in at least five groups. The fixed list replaces that rule. No outcome had been seen, so this is a correction and not a second revision.

**Version 2 is weaker than version 1 by design.** If it passes, a result from it describes an attacker who is not allowed to stack edits, and must be reported with that limit and next to version 1.

## Cues

A cue may name any numeric feature that a page's available edits act on, or **the URL's wording**. The rule is the same for both: the largest score reduction when that item is set to its detector-training median or mode. For wording, the item is the total log-odds contribution of the URL's character sequences. The other detectors do not use wording, so it is never their cue.

## Attackers

The learning methods, their selection, the 20 draws and the 100 random-cue draws are those of [Step 20](step-20-cue-aware-vector-protocol.md). Each draw has 300 learning pages from different groups, or all groups if fewer are detected.

The arms are a fixed order, the trained attacker with no cue, a random cue, one model-selected cue or the top three, a forced cue, and the perfect hint.

## Comparison fixed in advance

**Main:** trained attacker with the model-selected cue minus without it, for the URL-character detector, at five total queries, with a 95% interval from 10,000 group resamples.

The labels and the 5-point margin are those of Step 20. All other comparisons, detectors and query limits are descriptive.

The evaluation also reports the room, cue coverage, detected groups (at least 200) and recall (at least 50%) on development pages. These are conditions for a later held-out test. The main result is reported whether or not they hold.

Separate code replays every saved query order and recounts all rates, differences, intervals and labels.

## Running

```sh
PYTHONPATH=src .venv/bin/python -m compphish_impl.phish360_cue_aware_study design \
  --config configs/phish360_cue_aware_source_v1.json \
  --edits configs/phish360_source_edits_v1.json \
  --step14-config configs/phish360_detector_training_v1.json \
  --step14-aggregate data/manifests/step14_phish360_detector_training_aggregate.json \
  --registry /path/to/compphish_v4_feature_registry.json \
  --features .runs/step14-phish360-detectors-clean/private_train_dev_features.jsonl \
  --phish .runs/step10-phish360/Phish360_phish.parquet \
  --model-dir .runs/step21-models-v1 \
  --output-dir .runs/step21-design-v1
```

For the second stage, replace `design` with `evaluate`, add `--design` with the committed design aggregate, and give a new output directory.
