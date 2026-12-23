# Step 20 protocol: explanations and a verdict-trained attacker, on feature vectors

**Written before any Step 20 run on the dataset.** The code has only been run on synthetic data. The settings are in `configs/compphish_cue_aware_vector_v1.json`, and the code refuses any other version of that file.

## Question and status

Does a truthful explanation still help an attacker who has already learned from the detector's verdicts?

- **Experiment A** compares trained and untrained attackers, with and without the model-selected cue. It adds two uses of the published FIGA attack.
- **Experiment B** changes only the explanation: none, a random cue, one model-selected cue, the top three cues, SHAP or LIME.

Both partitions used here were opened by earlier work, so **every result is exploratory**. An outcome is a flip of a detector's verdict on a feature vector. No URL, HTML or page is edited, and Phish360 is not read.

## Data and detectors

| Item | Value |
| --- | --- |
| Detectors | Step 5 logistic regression and gradient boosting, unchanged and checked by hash |
| Attacker learns on | Detected phishing rows of the original development partition |
| Evaluated on | All detected phishing rows of the original final partition |
| Candidate changes | The single-feature changes of Step 19, at most 20 per row |

The detectors were not fitted on the attacker's learning rows. Those rows did inform the detectors' settings and thresholds. The newer random-cue test partition is not used, because it has only 167 and 180 detected groups.

## Attackers

**Learning.** A trained attacker sees the verdict of every candidate change on 300 learning rows, each from a different connected group. It never sees a score. It also sees each row's own features. With an explanation, it sees that explanation on the learning rows and on the target row, and may use or ignore it.

**Learning methods.** Two are offered to every arm:

1. The Step 7 verdict table: smoothed flip rates among learning rows with the same three yes/no facts and the same failed changes, backing off below 20 rows. With an explanation, rows with the same explanation are used first.
2. A ridge logistic model per candidate, on the twelve features and the explanation. It is refitted on rows where the changes tried so far also failed, for up to three failures.

Five-fold cross-validation on the learning rows picks the method with more flips at five queries. Ties keep the table.

**Repeats.** Learning is repeated over 20 draws of 300 rows. A row's result is its average over the draws. Intervals are therefore conditional on these draws.

| Arm | First change | Later changes |
| --- | --- | --- |
| `untrained_none` | Registry order (V in Step 19) | Registry order |
| `untrained_cue` | The cued feature (M-global in Step 19) | Registry order |
| `trained_none` | Learned | Learned |
| `trained_one_cue`, `trained_top_three`, `trained_shap_three`, `trained_lime_three`, `trained_random_cue` | Learned with the explanation | Learned with the explanation |
| `forced_cue` | The cued feature | Learned without the explanation |
| `perfect_hint` | A change that works, if one exists | Learned without the explanation |
| `figa_order` | FIGA's feature ranking and direction | The same ranking |

## Explanations

- **One cue and top three:** the features with the largest score reductions when set to the training median or mode. Each must have a candidate change, differ from that reference and reduce the score. Rows with no such feature stay in the analysis.
- **Random cue:** one random feature with a candidate change, drawn afresh for every row, with 100 draws.
- **SHAP:** the three largest exact interventional Shapley values of the raw score, with their signs, against 100 training rows. All twelve features can be named. The closed form is tested against full enumeration.
- **LIME:** the three largest weights of a local ridge model on quartile-bin indicators, with their signs, from 5,000 neighbours. The kernel width and penalty follow the published package. Neighbours take real training values instead of draws from a fitted normal. This is an own implementation, not that package.

For logistic regression, SHAP and the cue rule are nearly the same calculation. **Boosting is therefore the main detector in Experiment B.**

## FIGA

FIGA sends no queries while it builds an attack, so it needs adapting. The attacker ranks features by Gini importance in a random forest fitted on the labelled development partition. Direction runs from the phishing mean to the benign mean.

- **`figa_order`** uses that ranking and direction on the shared single-feature changes.
- **The published form** moves the top n features together by a total share epsilon. Up to four (n, epsilon) settings are chosen on learning rows and submitted in turn. It changes several features at once, so it is reported apart and not compared directly.

## Comparisons fixed in advance

All use five total queries, counting the initial positive verdict. Results at 2, 3, 10 and 20 queries are descriptive.

| Experiment | Comparison | Interval |
| --- | --- | --- |
| A, main | `trained_one_cue` minus `trained_none`, per detector | 97.5% |
| A, second | Untrained cue gain minus trained cue gain, per detector | 97.5% |
| B, main (boosting) | One cue minus random cue; top three, SHAP and LIME each minus one cue | 98.75% each |

The untrained rates are already public from Step 19. Intervals resample whole connected groups 10,000 times.

Labels are applied in this order, with a margin of 5 points:

1. **No material effect:** the whole interval lies between -5 and +5.
2. **Positive:** the interval is above zero and the estimate is at least 5.
3. **Negative:** the interval is below zero and the estimate is -5 or lower.
4. **Unclear:** anything else.

**Value of a cue.** The trained arms are repeated with 25, 50, 100, 200 and 300 learning rows. The report gives the number of rows an attacker without a cue needs to match the untrained attacker with a cue, by linear interpolation. This is descriptive.

## Checks

- The trained attacker must beat the fixed order on its own learning rows, before any evaluated outcome is summarised.
- The perfect hint must flip every reachable row at the second query.
- Separate code replays every saved query order and recounts all rates, differences, intervals and labels.
- At least 200 detected groups are required.

Every result is reported whatever its size or direction. Any deviation will be listed in the results file.

## Running

Commit first: the command refuses a modified checkout. The output directory must be new.

```sh
PYTHONPATH=src .venv/bin/python -m compphish_impl.cue_aware_vector_study \
  --config configs/compphish_cue_aware_vector_v1.json \
  --candidate-grammar configs/compphish_vector_studies_v1.json \
  --matrix /path/to/compphish_v4_feature_matrix.csv \
  --registry /path/to/compphish_v4_feature_registry.json \
  --step05-aggregate data/manifests/step05_detector_baselines_aggregate.json \
  --step05-model-dir .runs/step05-train-verified/models \
  --output-dir .runs/step20-cue-aware-vector
```
