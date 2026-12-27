# Step 25 results: no single first change could cost T five points at five queries

**Main answer: "no" in all eight settings.** If one change is forced first, the largest possible five-query loss is 0.90 points (95% interval 0.55 to 1.29).

**Two qualifications belong with that answer:**

- **Forcing all changes of the cued feature costs more.** For boosting source edits the worst loss is 4.59 points on CompPhish and 4.26 on Phish360. Both intervals cross 5, so the answer there is **"unclear"**.
- **At three queries one forced change can cost more than five points.** For boosting on vectors the worst loss is 9.26 points (7.88 to 10.66). An attacker that resumed its old order could lose at most 4.41. This result is descriptive.

Every result is exploratory, because all pages were opened by earlier steps. The rules are in the [protocol](step-25-first-cue-loss-protocol.md). The numbers come from the [vector](../data/manifests/step25_first_cue_vectors_aggregate.json) and [source-edit](../data/manifests/step25_first_cue_sources_aggregate.json) aggregates.

## Worst loss at five queries

Points, draw-aware, with 95% group intervals. "One change" is the main cue set (`feature`): T's best change within the worst feature. The source edits have one learning draw.

| Setting | T's success | One change (main) | Any single change (k = 1) | All changes of the feature |
| --- | ---: | ---: | ---: | ---: |
| CompPhish vectors, logistic | 98.56% | 0.14 (0.00 to 0.38) | 0.14 (0.00 to 0.38) | 0.40 (0.08 to 0.82) |
| CompPhish vectors, boosting | 91.11% | 0.90 (0.55 to 1.29) | 0.99 (0.60 to 1.43) | 1.56 (0.99 to 2.18) |
| CompPhish edits, logistic | 52.87% | 0.00 (0.00 to 0.00) | 0.00 (0.00 to 0.00) | 2.36 (1.22 to 3.64) |
| CompPhish edits, boosting | 78.87% | 0.00 (0.00 to 0.00) | 0.92 (0.13 to 2.02) | 4.59 (2.80 to 6.61) |
| CompPhish edits, URL-character | 3.34% | 0.00 (0.00 to 0.00) | 0.21 (0.00 to 0.53) | 0.42 (0.00 to 0.99) |
| Phish360 edits, logistic | 10.16% | 0.39 (0.00 to 1.24) | 0.39 (0.00 to 1.24) | 0.39 (0.00 to 1.24) |
| Phish360 edits, boosting | 32.98% | 0.27 (0.00 to 0.83) | 1.33 (0.26 to 2.83) | 4.26 (2.22 to 6.53) |
| Phish360 edits, URL-character | 13.87% | 0.18 (0.00 to 0.56) | 0.18 (0.00 to 0.56) | 0.90 (0.18 to 1.78) |

- **Draw-blind (vectors, one change):** 0.14 (0.00 to 0.38) for logistic and 0.68 (0.42 to 0.97) for boosting. When the cue is chosen on half the draws and scored on the other half, boosting gives 0.47 (0.27 to 0.69).
- **Cues that the model-based rule could name (vectors):** 0.14 and 0.51 points.
- An interval of 0.00 to 0.00 means that no resample changed the value. It does not mean there is no uncertainty.
- "No" was certain in advance for the URL-character detector on CompPhish, where T flips only 3.34% of pages.

## What recomputing adds, at three queries

Descriptive. "Room" is D_1(3), the most that a resuming attacker could lose to one change. "Added by recomputing" is the worst loss minus the worst loss if the attacker resumed.

| Setting | T's success | Room | Worst loss, one change | Added by recomputing | Any single change |
| --- | ---: | ---: | ---: | ---: | ---: |
| CompPhish vectors, logistic | 98.48% | 0.44 (0.16 to 0.78) | 1.21 (0.47 to 2.23) | 0.76 (0.23 to 1.54) | 1.57 (0.61 to 2.97) |
| CompPhish vectors, boosting | 90.45% | 4.41 (3.68 to 5.19) | 9.26 (7.88 to 10.66) | 4.84 (3.95 to 5.78) | 9.72 (8.26 to 11.19) |
| CompPhish edits, logistic | 52.87% | 2.36 (1.22 to 3.64) | 2.36 (1.22 to 3.64) | 0.00 (0.00 to 0.00) | 3.55 (2.17 to 5.09) |
| CompPhish edits, boosting | 77.56% | 2.76 (1.51 to 4.25) | 2.62 (1.39 to 4.09) | 0.00 (0.00 to 0.00) | 3.81 (2.21 to 5.65) |
| CompPhish edits, URL-character | 3.34% | 0.42 (0.00 to 0.99) | 0.42 (0.00 to 0.99) | 0.00 (0.00 to 0.00) | 0.63 (0.11 to 1.26) |
| Phish360 edits, logistic | 10.16% | 0.00 (0.00 to 0.00) | 0.39 (0.00 to 1.24) | 0.39 (0.00 to 1.24) | 0.78 (0.00 to 2.02) |
| Phish360 edits, boosting | 30.59% | 2.13 (0.80 to 3.71) | 3.99 (2.12 to 6.15) | 1.86 (0.54 to 3.38) | 3.99 (2.12 to 6.15) |
| Phish360 edits, URL-character | 13.87% | 0.72 (0.17 to 1.48) | 0.90 (0.18 to 1.78) | 0.18 (0.00 to 0.56) | 0.90 (0.18 to 1.78) |

- **The bound of Proposition 6 does fail for T on real detectors, not only in a made-up example.** The clearest cases are boosting on vectors (4.84 points added) and on Phish360 edits (1.86).
- For boosting on vectors, the draw-blind loss is 7.94 (6.83 to 9.07), and 6.41 (5.41 to 7.45) with split draws. The loss is therefore not only noise from picking a maximum.
- **At two queries** the attacker has one try, so any cue that does not flip the page removes T's whole success on it. The worst loss equals or nearly equals T's success rate in every setting. This says little about cues.
- **At ten queries** the largest worst loss is 0.32 points in any cue set, and at 20 it is zero everywhere.

## Policy B against the worst first cue

Phish360 development, URL-character detector, 555 pages.

| Queries | Loss from policy B | Worst loss, one change | Difference |
| ---: | ---: | ---: | ---: |
| 2 | 12.97 (10.09 to 15.96) | 13.15 (10.24 to 16.18) | 0.18 (0.00 to 0.56) |
| 3 | 0.72 (0.17 to 1.48) | 0.90 (0.18 to 1.78) | 0.18 (0.00 to 0.56) |
| 5 | 0.00 (0.00 to 0.00) | 0.18 (0.00 to 0.56) | 0.18 (0.00 to 0.56) |
| 10, 20 | 0.00 | 0.00 | 0.00 |

**Policy B was one page away from the worst possible cue at every limit up to five.** Its failure to protect at five queries was therefore not a poor choice of cue. No other single first change could have protected more than one page of 555.

The other observed cues at five queries caused no loss, or a small gain for the attacker, except M on Phish360 URL-character edits (0.18). `forced_cue` changed success by +0.17 (logistic) and +0.61 (boosting) points.

## Checks and deviations

- All protocol checks passed. T and `forced_cue` reproduced the Step 20 rates, and T, M and policy B reproduced the Step 7, 15 and 18 counts at every limit.
- The order-keyed version of T changed the query count of 1 of 15,180 page-draws for boosting and none for logistic. The boosting rate at ten queries moved from 91.397% to 91.390%, and no other rate changed.
- No fixed-order loss exceeded D_k(q) in 189,885 page, cue and limit cases.
- Separate code replayed 832,463 saved orders and recounted every worst loss.
- **Deviation from the protocol text:** none in data, settings or code. The run was made once, at commit b74e323. The aggregates were committed from the run machine through another branch and are byte-identical to its files.

## What may and may not be claimed

| Result | May claim | Must not claim |
| --- | --- | --- |
| Five queries, one change | On the evaluated pages and learning draws, no single first change could have lowered T's five-query success by five points. | That truthful cues, or cues in general, cannot hurt or protect. |
| Five queries, whole feature | For boosting source edits, forcing a whole feature could cost about 4 to 5 points, and five points is not excluded. | That a first cue is harmless however it is followed. |
| Three queries | For boosting on vectors, recomputing about doubled the loss that displacement alone allows. | That adaptive attackers are generally more fragile, or that a defender could find the worst cue in practice. |
| Policy B | At five queries, no other single first change could have protected more than one extra page. | That policy B is optimal, or that disclosure policies cannot protect. |

**Limits.** The worst cue is chosen with knowledge of every verdict, which no defender has before showing it. The attacker is assumed to follow the cue and then continue with T's rule. The values cover these pages, changes and draws only. Intervals do not cover new learning draws and are not corrected for eight settings.
