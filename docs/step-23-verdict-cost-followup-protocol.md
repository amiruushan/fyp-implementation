# Step 23 protocol: the verdict-cost comparison with equal rules

**This is a post hoc analysis.** It was planned after the [Step 22 results](step-22-verdict-cost-results.md) were seen, and it uses the same CompPhish pages. It can correct the comparison but cannot confirm anything. The settings are in `configs/compphish_verdict_cost_v2.json`, and the code refuses any other version of that file. Phish360 is not read.

## What went wrong in Step 22

Each attacker chose its own query limit, and limits that missed the target in any development campaign were rejected. The attacker without a cue got 10 queries per page and the others got 5. A random cue also saved as much as the real one.

## What changes

| | Step 22 | Step 23 |
| --- | --- | --- |
| Queries per page | Chosen by each attacker | **5 for every attacker** |
| Learning weight | Chosen by each attacker | The one the attacker without a cue chose in the Step 22 design, for every attacker |
| Campaign | Until 25 pages flip | **200 pages for every attacker**, so none can run out |
| Cost | Verdicts for 25 flips | All verdicts divided by all flips |
| Main comparison | One cue against no cue | **Real cues against random cues** |

The detectors, candidate changes, learning rule, cues and FIGA starting order are unchanged. The hardened detector from Step 22 is used as it is.

**An explanation can still be ignored.** Each attacker with an explanation chooses one of four uses on development pages: ignore it, start with the named features, learn separately for every explanation, or both. A random cue gets the same four choices as a real one.

## Comparisons

For the hardened detector, as the percentage of verdicts per flipped page that is saved:

1. **One model-selected cue against one random cue.**
2. **Top three cues against three random cues.** The numbers of named features match, so the comparison is about which features are named, and not how many.

Each has a 97.5% interval from 2,000 resamples of whole groups. Random cues use 20 draws. The labels and the 10% margin are those of Step 22.

**Descriptive only:** one cue and the top three against no cue (also at 97.5%), SHAP, LIME, the perfect hint, the two existing detectors without intervals, and limits of 2, 3, 10 and 20 queries with each attacker's use of the explanation unchanged.

## Check before the final pages are used

A second, independent set of random cues must cost within 5% of the first set on development pages, for both one and three cues. If this placebo check fails for the hardened detector, the run stops without evaluating the final pages.

Separate code replays every campaign of the five compared attackers, and recounts all costs, savings, intervals and labels. It also refuses unequal limits or learning weights.

**There is one run and no further correction.** The result is reported whatever its size or direction. Step 22 stays in the record as it was.

## Running

```sh
PYTHONPATH=src .venv/bin/python -m compphish_impl.verdict_cost_followup \
  --config configs/compphish_verdict_cost_v2.json \
  --candidate-grammar configs/compphish_vector_studies_v1.json \
  --matrix /path/to/compphish_v4_feature_matrix.csv \
  --registry /path/to/compphish_v4_feature_registry.json \
  --step05-model-dir .runs/step05-train-verified/models \
  --model-dir .runs/step22-models \
  --design data/manifests/step22_design_aggregate.json \
  --output-dir .runs/step23-followup
```
