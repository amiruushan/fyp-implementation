# Step 24: post hoc reanalysis of saved results

**These analyses were chosen after the results were known.** They use saved query histories only. No detector was loaded or queried, no new page was attacked, and the reserved Phish360 part stayed closed. The numbers are in the [aggregate](../data/manifests/step24_saved_result_reanalysis_aggregate.json).

Intervals resample connected groups 10,000 times with seed 20261230, so they differ slightly from the published ones. Before use, the script checks each input's recorded SHA-256 and recounts the published success rates (Steps 19 and 20).

| Analysis | Saved input under `.runs/` | Code |
| --- | --- | --- |
| Total queries | `step20-cue-aware-vector/private_pages.jsonl`, `private_orders.jsonl`; Step 20 aggregate for the learning curve | `total_queries` |
| Random-cue precision | `step19-vector-studies/traces.jsonl` | `random_cue_precision` |
| Headroom precision | `step07-attacks-final/attack_traces.jsonl`, `step15-phish360-dev-attacks-clean/private_attack_traces.jsonl` | `headroom_precision` |
| Success by query limit | `step19-vector-studies/traces.jsonl` | `budget_curves` |
| Text overlap | Paper v15 source and 21 text files (listed below) | `text_overlap.py` |

The first four are functions in `src/compphish_impl/saved_result_reanalysis.py`.

## Success against total queries

Verdicts used to attack **one** page, with learning included:

| Attacker | Logistic: verdicts | Logistic: success | Boosting: verdicts | Boosting: success |
| --- | ---: | ---: | ---: | ---: |
| No learning, no cue | 5 | 49.07% | 5 | 68.38% |
| No learning, cue | 5 | 92.70% | 5 | 74.57% |
| No learning, no cue | 10 | 89.47% | 10 | 83.66% |
| No learning, cue | 10 | 96.94% | 10 | 84.98% |
| No learning, with or without cue | 16 | 98.81% | 17 | 91.83% |
| 25 learning pages, no cue | about 413 | 98.17% | about 407 | 87.50% |
| 300 learning pages, no cue | about 4,897 | 98.56% | about 4,826 | 91.11% |

**For one page, learning never pays.** Without any learning, 16 verdicts (logistic) or 17 (boosting) already reach the best possible rate.

**Learning pays only when its cost is spread over many pages.** With 300 learning pages and a limit of five queries per page, learning lowers the verdicts per flipped page only after about this many attacked pages:

| Compared with | Logistic | Boosting |
| --- | ---: | ---: |
| No learning, no cue | 680 (95% interval 577 to 792) | 2,396 (1,984 to 2,918) |
| No learning, cue | 15,509 (10,849 to 24,701) | 3,478 (2,856 to 4,300) |

This limits the Step 20 finding. The cue is redundant for an attacker who has **already** learned. It is not shown to be redundant when the learning verdicts are counted and few pages are attacked.

**What the saved data does not support:**

- The exact number of learning verdicts was not saved. The estimate uses the mean number of changes on the evaluated pages (16.31 and 16.07; range 14 to 19), so 300 pages cost roughly 4,200 to 5,700 verdicts.
- For fewer than 300 learning pages, only average success at five queries was saved. Those points have no interval or break-even number. Break-even would probably come much sooner with 25 pages.
- Nothing was measured between about 20 and 400 total verdicts.
- Steps 22 and 23 are inconclusive and are not used here.

## Precision of the two failed requirements

### Headroom for the URL-character detector

| Pages | Groups | Pages left for a cue | Headroom | 95% interval |
| --- | ---: | ---: | ---: | ---: |
| Phish360, 555 | 451 | 6 | 1.08 points | 0.35 to 2.02 |
| CompPhish, 957 | 647 | 3 | 0.31 points | 0.00 to 0.73 |
| Both pooled, 1,512 | 1,098 | 9 | 0.60 points | 0.26 to 1.01 |

**The requirement of five points is still not met.** No resample reached it. This failure is not caused by too few groups: the interval is narrow and lies far below five points. Regrouping cannot create headroom. A true gain of five points was impossible here, because no cue could add more than the headroom.

The pooled row is descriptive, because the two archives have separately trained detectors and different pages.

### Random-cue study: 200 matched groups

| | Logistic | Boosting | Both pooled |
| --- | ---: | ---: | ---: |
| Matched groups | 128 | 124 | 143 |
| Groups with any detected page | 167 | 180 | 186 |
| Effective number of groups | 15.1 | 15.4 | not computed |
| Published half-width (points) | 10.84 | 6.28 | 5.00 (95% level) |
| Smallest effect with 80% power | 15.8 points | 8.6 points | 7.1 points |
| Power for a true 5-point effect | 10% | 33% | 50% |
| Power for a true 10-point effect | 39% | 91% | 98% |

**The requirement of 200 groups cannot be met with these pages.** Even with every detected page included, both detectors together cover only 186 groups. Groups are the independent units, so splitting them would be wrong and merging them lowers the count. The result stays descriptive.

- One group holds 70 of the matched pages (361 for boosting, 338 for logistic regression). The effective number of groups allows for this imbalance: the study is about as precise as one with 15 equal groups.
- Pooling gives M minus R of +15.59 points (95% interval 9.94 to 19.94). It averages two very different effects (+30.18 and +1.94) over largely the same pages, so it is **not** a replacement for the separate results.
- The first study has no random-cue arm and cannot be pooled. The page-level rows of the earlier pilot (332 and 366 groups) and of the earlier evaluation are not among the saved results.
- Power uses a normal approximation and the observed standard error. It describes the design, and says nothing about whether the effect is real.

## Success by query limit

The histories give the exact result at every limit from 2 to 20, so **no curve was fitted**. A smooth curve would also hide real reversals: for boosting, M is 10.19 points *worse* than S at three queries.

Limits from which each condition holds at every higher limit:

| Contrast | Detector | Estimate below 5 points | Whole 97.5% interval within ±5 | No difference at all |
| --- | --- | ---: | ---: | ---: |
| M minus S | Logistic | 11 | 11 | 12 |
| M minus S | Boosting | 9 | 15 | 17 |
| M minus R | Logistic | 12 | 12 | 13 |
| M minus R | Boosting | 8 | 10 | 17 |

At 10 queries M minus S is 6.63 points for logistic regression, and at 11 it is 1.66 (−0.29 to 3.92). The five-point margin comes from Step 20 and was not set in advance for this use. The intervals are for one limit at a time.

## Text overlap

The abstract and main text of paper v15 (about 10,970 words) were compared word for word with 21 texts. **No run of eight or more words was shared, except the standard statement that the authors declare no conflicts of interest.**

- **15 cited papers, in their arXiv versions:** 2106.14815, 2210.13660, 2212.05380, 2108.13930, 2212.04454, 2111.10085, 2206.14004, 2306.06123, 2306.05816, 1602.04938, 1705.07874, 1807.07838, 2010.09470, 2410.07997, 2509.21772. The PhishLumos text is the shorter conference version, not the cited article.
- **Four related papers that are not cited:** 2602.10299, 2611.09375, 2603.19204, 2306.02895.
- **Two IEEE Access papers by the co-authors:** 10.1109/ACCESS.2026.3757654 and 10.1109/ACCESS.2026.3706484.

The other cited papers were not checked. The method finds copied wording only, not paraphrase, and does not replace a service such as iThenticate. First author's statement: there is no earlier submission to compare with.

## Running

```sh
PYTHONPATH=src .venv/bin/python -m compphish_impl.saved_result_reanalysis --output step24.json
PYTHONPATH=src .venv/bin/python -m compphish_impl.text_overlap --manuscript manuscript.tex --texts folder_of_txt_files
```
