# Step 22 protocol: how many verdicts does one explanation save?

**Written before any Step 22 run on the dataset.** The code has only been run on synthetic data. The settings are in `configs/compphish_verdict_cost_v1.json`, and the code refuses any other version of that file. This is stage 1 of the approved plan. Stages 2 and 3, on Phish360, are not approved and are not part of this step.

## Question and status

When every verdict an attacker uses is counted, how many does one truthful cue save?

Step 20 gave the attacker its practice verdicts without counting them. Here there is no separate practice. Both partitions had been opened by earlier work, so **every result is exploratory**. An outcome is a flip on a feature vector. No URL, HTML or page is edited, and Phish360 is not read.

Step 20 already showed large cue gains before any practice, so a positive result on the two existing detectors would be partly expected. **The hardened detector is the real test.**

## The campaign

- The attacker takes detected phishing pages in random order, one random page from each connected group. It stops at **25 flipped pages**.
- The first verdict on every page counts, and so do all verdicts on pages that never flip.
- The candidate changes are the single-feature changes of Steps 19 and 20.
- Each result is the mean over 200 page orders, and all attackers use the same orders.

**How it learns.** Every candidate starts with a chance of flipping that falls with its place in a prior order. That chance is then shrunk towards the results so far, in four steps: on all pages, on pages with the same three visible facts, after the same last failure, and under the same explanation. The attacker submits the candidate with the highest chance.

| | Without an explanation | With an explanation |
| --- | --- | --- |
| Prior order | FIGA's published ranking and direction, as in Step 20 | The same, or with the named features first |
| Learning by explanation | None | Off or on |
| Queries per page, with the first verdict | 2, 3, 5, 10 or 20 | The same |
| Weight of the broader estimate | 1, 4 or 1000 verdicts (1000 is almost no learning) | The same |

Each attacker uses the combination that needs the fewest verdicts on development pages. **An attacker with an explanation can therefore ignore it.** It has four times as many combinations to choose from, which could favour it slightly on development pages but not on the final ones.

## Detectors

The two Step 5 detectors are unchanged. **The main detector is a hardened boosting model.** It starts from the Step 5 boosting settings and is retrained five times. Every round adds, for each training phishing row that is detected and can be flipped, its lowest-scoring single change, labelled as phishing. The threshold is set on benign development rows at a 2% false-positive target.

The last round is used whatever its result, and no round is selected. This defence is trained on the same list of changes that the attacker uses, which favours the defender.

## Two stages

**1. Design, on the training and development partitions.** It hardens the detector and compares the attacker without a cue with one given a perfect hint. **It never runs an attacker with a realistic explanation, so no choice here can depend on a cue's gain.** All of these must hold for the hardened detector:

| Check | Minimum |
| --- | --- |
| Both attackers always reach 25 flips on development pages | Yes |
| Room: verdicts saved by the perfect hint | 20% |
| Detected development groups | 200 |
| Development recall at the 2% target | 50% |

If any check fails, the step stops and is reported. There is no second hardening recipe and no revision.

**2. Evaluation, on the original final partition, once.** It needs a committed design that passed, with unchanged inputs and detectors. The attackers with explanations choose their combinations on development pages first.

## Comparison fixed in advance

**Main:** percentage of verdicts saved by the model-selected cue against no cue, for the hardened detector, with a 95% interval. The interval reruns both campaigns on 2,000 resamples of whole groups. A group drawn twice acts as two groups with the same pages. The interval does not include the attackers' choices on development pages or the detector's training.

Labels are applied in this order, with a margin of 10%:

1. **No material effect:** the whole interval lies between -10% and +10%.
2. **Positive:** the interval is above zero and the saving is at least 10%.
3. **Negative:** the interval is below zero and the cue costs at least 10% more.
4. **Unclear:** anything else.

**Descriptive only:** the existing detectors, a random cue (20 draws), the top three cues, SHAP, LIME, the perfect hint, targets of 10 and 50 pages, and positive verdicts counted alone. LIME and the top three cues were not named in the plan. They are kept because the Step 20 code already computes them.

The evaluation also reports whether the final partition has 200 detected groups and 50% recall. The main result is reported whether or not it does.

## Checks

Separate code without array operations replays every saved campaign for the main pair of attackers, one verdict at a time, and must find the same submissions. It then recounts the saving, the interval from the saved resample means, and the label.

Every result is reported whatever its size or direction, with any deviation.

## Running

```sh
PYTHONPATH=src .venv/bin/python -m compphish_impl.verdict_cost_study design \
  --config configs/compphish_verdict_cost_v1.json \
  --candidate-grammar configs/compphish_vector_studies_v1.json \
  --training-config configs/detector_training_v1.json \
  --matrix /path/to/compphish_v4_feature_matrix.csv \
  --registry /path/to/compphish_v4_feature_registry.json \
  --step05-aggregate data/manifests/step05_detector_baselines_aggregate.json \
  --step05-model-dir .runs/step05-train-verified/models \
  --model-dir .runs/step22-models \
  --output-dir .runs/step22-design
```

For the second stage, replace `design` with `evaluate`, add `--design` with the committed design aggregate, and give a new output directory.
