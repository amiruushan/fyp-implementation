# Statistical adequacy and failed gates

These gates are evaluated on the original population and protocol for each study. No threshold is changed and no study is pooled with another. A reproduced interval is distinguished from one read from an aggregate.

| Study | Group-count condition | Precision condition | Other feasibility condition | Decision |
| --- | --- | --- | --- | --- |
| Original M–S vector logistic | 268 matched groups; original study's projected precision and freeze records are in PoC | Replayed adjusted 97.5% interval [45.7865, 60.5637] points; half-width 7.3886 points | Coverage 344/589 = 58.40%; abstract-vector endpoint only | Main five-query estimate/interval **VERIFIED from saved rows**; not independent cohort confirmation. |
| Original M–S vector boosting | 237 matched groups | Replayed [8.8737, 18.7500]; half-width 4.9381 points | Coverage 299/759 = 39.39% | Same bounded status. |
| M–R logistic | **75 < 200: FAIL**, reported aggregate only | Reported [17.8571, 55.5556]; half-width **18.8492 > 8: FAIL** | Coverage 198/484 = 40.91%; one seeded R draw | **Inadequate confirmation**. Matched group count and CI cannot be independently replayed without original rows/IDs. |
| M–R boosting | **72 < 200: FAIL**, reported aggregate only | Reported [0.4566, 15.9236]; half-width 7.7335 ≤ 8: PASS arithmetically | Coverage 218/511 = 42.66% | **Inadequate confirmation** due to group floor. |
| Step 15 Phish360 URL-character source edit | 451 detected development groups ≥ 200: PASS | Replayed M–V interval half-width 0.34787 ≤ 8: PASS | Coverage 521/555 ≥ 50%: PASS; reachable headroom **1.08108 < 5 points: FAIL** | **Development no-go**; reserved holdout sealed. |
| Step 18 bounded B policy | Same 451 outcome-exposed development groups | Reported B–M half-width 0.277 ≤ 8 | B cue coverage 555/555; same **1.08108-point** headroom: FAIL | **Exploratory development no-go**, not an independent repair. |

The 200-group and eight-point rules were stated for the second vector study and later development feasibility designs. They are not retroactively imposed on the first M–S paper result. A group bootstrap interval may be narrow even when an important population or feasibility gate fails; Step 15 demonstrates this because V already reaches 77 of only 83 candidate-reachable starts at five queries. More code cannot create missing independent groups or additional reachable headroom in the frozen evidence.
