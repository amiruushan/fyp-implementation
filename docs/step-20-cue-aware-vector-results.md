# Step 20 results: explanations and a verdict-trained attacker, on feature vectors

**Once an attacker has learned from the detector's verdicts, a truthful explanation adds no material benefit at five queries.** The same cue adds 43.63 and 6.19 points for an untrained attacker. Every result here is exploratory.

The rules are in the [protocol](step-20-cue-aware-vector-protocol.md), committed before the run (`bdd36c4`). It was run once, with no deviation. The numbers come from the [aggregate](../data/manifests/step20_cue_aware_vector_aggregate.json).

## Success within five queries

| Attacker | Logistic regression | Gradient boosting |
| --- | ---: | ---: |
| Evaluated rows / groups | 589 / 425 | 759 / 539 |
| Untrained, no cue | 49.07% | 68.38% |
| Untrained, with the cue | 92.70% | 74.57% |
| FIGA order | 98.81% | 81.42% |
| Trained, no cue | 98.56% | 91.11% |
| Trained, random cue | 98.56% | 91.03% |
| Trained, one model-selected cue | 98.56% | 91.09% |
| Trained, top three cues | 98.56% | 91.19% |
| Trained, SHAP | 98.47% | 91.14% |
| Trained, LIME | 98.57% | 91.11% |
| Trained, cue forced first | 98.73% | 91.71% |
| Perfect hint | 98.81% | 91.83% |

The untrained rates equal those of Step 19, as they should.

## Experiment A

Differences in points, with 97.5% group intervals.

| Comparison | Logistic regression | Gradient boosting |
| --- | --- | --- |
| Trained cue gain (main) | 0.00 [0.00, 0.00], **no material effect** | -0.01 [-0.17, 0.19], **no material effect** |
| Untrained cue gain | 43.63 [37.54, 49.92], positive | 6.19 [2.91, 9.80], positive |
| Drop in gain after training | 43.63 [37.54, 49.92], positive | 6.21 [2.99, 9.71], positive |

**Value of a cue.** With 25 learning rows and no cue, the attacker already reaches 98.17% and 87.50%, which is above the untrained attacker with the cue. Interpolation gives about 22 and 8 rows. These two numbers are rough, because no size between 0 and 25 was run. Each learning row costs one verdict per candidate change, so 25 rows can cost up to about 500 verdicts.

**FIGA.** Its published form changes several features at once and flips 99.83% and 99.87% of rows with its first submission. It is not matched to the other attackers.

## Experiment B, boosting

Differences in points, with 98.75% group intervals. All four are labelled **no material effect**.

| Comparison | Difference |
| --- | --- |
| One cue minus random cue | 0.06 [-0.10, 0.23] |
| Top three minus one cue | 0.10 [-0.04, 0.28] |
| SHAP minus one cue | 0.05 [-0.21, 0.23] |
| LIME minus one cue | 0.01 [-0.16, 0.18] |

At two queries, a descriptive result, SHAP reaches 88.08% against 86.04% with no explanation.

## What limits these results

- **There was almost no room left.** The perfect hint beats the trained attacker by only 0.25 and 0.72 points at five queries. No explanation could have reached the 5-point margin.
- So the results support "learning from verdicts makes the cue redundant here". They do not support "explanations are safe" or "all explanations are equal".
- The attacker is allowed many verdicts while learning. A limit on total queries, learning included, was not tested.
- Both partitions had been opened before, and the changes are to feature vectors, not to pages.

## Checks

The trained attacker beat the fixed order on its own rows, and the perfect hint flipped every reachable row at query two. Separate code replayed 327,564 query orders and recounted all 14 comparisons.
