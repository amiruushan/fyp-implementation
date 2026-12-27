# Claims report for the novelty work (Steps 25 to 27)

This report says what each result allows the paper to claim. It does not edit the manuscript. Section numbers refer to manuscript v24.

## Results by stage

**Stage 1 (Step 25): how much can one forced first cue cost the trained attacker?**

| Question | Result | Interval | Status | Limits |
| --- | --- | --- | --- | --- |
| Can one forced change cost 5 points at five queries? | No, in all eight settings. Largest loss 0.90 points | 0.55 to 1.29 (95%) | Exploratory | The worst cue is chosen knowing all verdicts |
| And forcing the whole feature? | Unclear for boosting source edits: 4.59 (CompPhish), 4.26 (Phish360) | 2.80 to 6.61; 2.22 to 6.53 | Exploratory | Same |
| At three queries, boosting vectors? | 9.26 points | 7.88 to 10.66 | Exploratory, descriptive | Same |

**Stage 2 (value of a cue in learning verdicts): not run on phishing data.** Pricing explanations in queries is already published ([check](step-25-prior-art-check.md)). Small trials on data without phishing pages failed their fixed rules for this idea ("verdict value") and for a second one ("lasting value"). Both were dropped, and detector rotation replaced them.

**Step 26: does a truthful cue weaken detector rotation?** CompPhish, boosting, half the features each, one edited try.

| Question | Result | Interval (98.75%) | Status | Limits |
| --- | --- | --- | --- | --- |
| Does rotation protect? | 31.55 points | 29.51 to 34.00 | Exploratory | Five pools, from 10 to 48 points |
| Does a truthful cue give it back? | 24.25 points | 22.97 to 25.57 | Exploratory | Five pools, from 3 to 40 points |
| Does the pool cue? | -0.43 points | -0.73 to -0.13 | Exploratory | One named feature |

**Step 27: is that confirmed on reserved Phish360 pages?** Same setting, 40 pools. The interval shown is the one over pools and page groups.

| Question | Result | Interval (98.75%) | Status | Limits |
| --- | --- | --- | --- | --- |
| 1. Does rotation protect? | **Yes**, 19.81 points | 15.67 to 23.93 | **Prospective** | Low recall: 36.2% |
| 2. Does a truthful cue weaken it? | **Yes**, 12.98 points | 9.80 to 16.26 | **Prospective** | Average of pools; feature vectors |
| 3. Does the pool cue avoid that? | **Yes**, 0.47 points | -0.42 to 1.49 | **Prospective** | Usefulness to people not measured |
| 4. Nine of 12 features each? | **Unclear**, 4.26 points | 2.19 to 6.55 | **Prospective**, secondary | |
| 5. Two edited tries? | **No**, 2.92 points | 1.91 to 4.08 | **Prospective**, secondary | |

## One sentence for each result

| Result | The paper may claim | The paper must not claim |
| --- | --- | --- |
| Step 25, one forced change | On the evaluated pages, no single first change could have lowered the trained attacker's five-query success by 5 points. | Cues cannot hurt or protect in general. |
| Step 25, whole feature | For boosting source edits, a loss of 5 points is not excluded. | A first cue is harmless however it is followed. |
| Step 25, three queries | For boosting on vectors, recomputing about doubled the loss that displacement alone allows. | Adaptive attackers are fragile in general. |
| Step 26 | In an exploratory CompPhish test, a truthful cue gave back most of the protection from rotating feature-diverse detectors. | This alone confirms the effect. |
| Step 27, claims 1 and 2 | In a prospective test on reserved Phish360 pages, a truthful cue gave back 12.98 of 19.81 points of protection from an attacker with one edited try. | Truthful explanations are unsafe in general, or the effect lasts beyond one edited try. |
| Step 27, claim 3 | A cue computed from the whole pool gave back less than 5 points in the same test. | The pool cue is proven safe, or equally useful to people. |
| Step 27, claim 4 | With nine of 12 features each, the data do not settle whether the effect passes 5 points. | The effect holds, or is absent, for similar detectors. |
| Step 27, claim 5 | With two edited tries the cue's gain was below 5 points. | Rotation is safe with explanations after two tries. Its protection was then small too (5.21 points). |
| Step 27, pages still caught | Rotation without a cue caught 8.99% after one edited try, and one full-feature detector 7.19%. | Rotation is better. The difference was not tested. |

## What Guo et al. and equivalence testing cannot provide

Guo et al. (ICML 2026, arXiv 2506.22740) was read in part. Check these lines against the full paper before use.

| Result | Beyond Guo et al. | Beyond equivalence testing |
| --- | --- | --- |
| Step 25 | A measured worst first cue for an attacker that relearns after each failure and has a query limit | The largest loss over all first cues, not only a test of the observed one |
| Steps 26 and 27, truthful cue | Their result for an ideal user assumes a fixed model whose features and prediction are seen. Here the active model is hidden, and the measured gain comes from the cue's link to that hidden choice | A mechanism and a predicted direction. The test only decides whether a difference passes the margin |
| Steps 26 and 27, pool cue | A cue built so that it does not depend on the hidden choice, and a measurement of it | **Nothing.** Claim 3 is itself this kind of margin test |
| The bound on the gain | Little. It is a standard argument about information, and should be presented as a tool | **Nothing** as a statistical method |

Also already known, and to be cited as such: rotation, splitting features between classifiers, and the fact that leaking a random choice weakens it. See the [prior-art check](step-26-prior-art-check.md). The nearest works are arXiv 2502.01313, 2402.08758 and 1504.06058. A search cannot prove that no equivalent exists.

## Which parts of the paper would need to change

| Part of v24 | Change needed |
| --- | --- |
| Abstract, contributions, conclusion | Add the prospective result with its limit of one edited try and its use of feature vectors |
| Section IX (rotation), its table, figure and RQ6 | Add Step 27 as the confirming test. Keep Step 26 marked exploratory |
| Sections VII-B, VII-C and XIII | They say the reserved Phish360 pages were not used by any detector or attack. That is true only until Step 27. Give the earlier reads (1,658 pages, features for 35) |
| Proposition on rotation | No change in content. State that it is a standard argument |
| Evidence classes | Step 27 is the prospective result for rotation. The plan was registered in the repository only |
| Discussion | Low recall, all defences weak after one edited try, averaging, one full-feature detector |
| Limitations | Same archive, large differences between pools, no real page edits, no user study, reserved pages used up |
| Related work | Check that the works named above are cited |
| Reproducibility and data statement | Cite a release that contains Steps 25 to 27 |
| Supplement | Secondary claims, all settings, both intervals, spread over pools, redraws |

## Effect on novelty

An independent check before the final test put novelty at 6.5, rising to 7 if Step 27 confirmed the effect. It did. That is an opinion, not a measurement, and no result here supports promising more than 7.
