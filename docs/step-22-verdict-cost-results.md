# Step 22 results: verdicts saved by one explanation

**The fixed rule labels the main result positive, but it does not show that a truthful cue helps.** The model-selected cue saves 31.3% of verdicts on the hardened detector (95% interval 24.5% to 37.6%). A random cue saves 30.9%. Most of the saving probably comes from a flaw in how the attacker without a cue was tuned.

The rules are in the [protocol](step-22-verdict-cost-protocol.md). The numbers come from the [design](../data/manifests/step22_design_aggregate.json) and [evaluation](../data/manifests/step22_evaluation_aggregate.json) aggregates. Every result is exploratory, and Phish360 was not used.

## The flaw

**The protocol made the comparison unfair.** It let each attacker pick its own settings, but rejected any setting that missed 25 flips in even one of 200 development campaigns.

- The attacker without a cue ended up with 10 queries per page. The attackers with one cue, real or random, had 5.
- A check after the run, on development pages only, showed why. With 5 queries, the attacker without a cue missed the target in 1 of 200 campaigns, so that setting was rejected. It needed 1,327.7 verdicts there, against 1,849.8 for the chosen setting. **That is 28% fewer without any cue.** This check was made by hand on the run machine, and its code is not in the repository.
- The comparison without a cue under equal settings was not run on the final pages, so the size of the error there is unknown.

A second problem is that some campaigns ran out of pages. On the final pages, 18 of 200 one-cue campaigns did, against none without a cue. Their cost was scaled up to 25 flips. The same happened in 50,924 of the 800,000 resampled campaigns (6.4%).

## Mean verdicts for 25 flipped pages

| Attacker | Hardened boosting (main) | Boosting | Logistic regression |
| --- | ---: | ---: | ---: |
| Final pages / groups | 709 / 505 | 759 / 539 | 589 / 425 |
| No cue | 2,726.2 | 82.5 | 52.7 |
| Random cue | 1,883.7* | 81.1 | 52.7 |
| One model-selected cue | 1,872.4* | 80.8 | 51.5 |
| Top three cues | 1,305.0* | 76.7 | 51.6 |
| SHAP | 1,856.4* | 72.9 | 51.9 |
| LIME | 1,923.2* | 68.8 | 52.6 |
| Perfect hint | 512.0 | 53.5 | 50.7 |

\* At least one campaign ran out of pages.

| One cue against no cue | Saving | 95% interval | Label under the fixed rule |
| --- | ---: | --- | --- |
| Hardened boosting (main) | 31.3% | 24.5% to 37.6% | Positive, but see the flaw above |
| Boosting | 2.1% | -0.6% to 2.3% | No material effect |
| Logistic regression | 2.3% | 1.3% to 3.0% | No material effect |

## What can be said

- **On the two existing detectors, one cue did not save a material share of verdicts,** even with practice counted. Both attackers had similar settings there. Logistic regression had only 3.7% of room on development pages, so little could have been found.
- **Hardening worked against this attack.** Detected development pages that one change can flip fell from 92.5% to 12.7%, for 2.8 points of recall (70.6% to 67.8%). The defence was trained on the attacker's own list of changes, so this favours the defender.
- **The top three cues are the only explanation that stands apart on the hardened detector,** with 52.1% fewer verdicts than no cue. This is descriptive, has no interval, and has the same tuning flaw.

**What cannot be said:** that a truthful cue saves verdicts on the hardened detector, or that it saves none. A fair comparison needs equal rules for all attackers and a direct contrast with the random cue. These pages have now been used, so it would be a post hoc analysis.

## Checks

The hardened detector passed all four design checks, with 80.3% of room. The final partition had 505 detected groups and 65.6% recall. Separate code replayed 1,200 campaigns and recounted the three savings. This confirms the arithmetic, not the fairness of the comparison.
