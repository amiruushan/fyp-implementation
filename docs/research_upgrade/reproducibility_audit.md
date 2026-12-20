# Read-only reproducibility audit (20 December 2026)

**Status: PARTIAL.** This audit improves the original M–S endpoint from manuscript arithmetic to saved-observation replay. It does not reproduce the entire historical experiment or the M–R paired bootstrap. `audit/verify_original_vector_saved.py` only reads hash-bound historical CSV/JSON and hashes model files; it does not load a model, score a row, create a cue, or run an attack. Its aggregate-only output is `original_vector_verification.json`. Private observations remain solely in the local PoC checkout.

## Verification levels

1. **Arithmetic verification:** use published counts to check an equation; does not verify that counts are real.
2. **Saved-evidence replay:** recompute results from the original retained row observations without new model calls. This is achieved for Step 11 at five queries and, separately, the Step 15 Phish360 development trace.
3. **Computational reproduction:** re-execute the original pipeline from its source inputs and frozen models/settings. Not performed; doing so on final rows would be a new evaluation and cannot replace history.
4. **Independent execution:** another researcher independently obtains authorised inputs and runs verification. Instructions exist, but this audit was executed locally by one agent only.
5. **Independent dataset confirmation:** use an unexposed, scientifically suitable separate cohort under a prospective protocol. Not performed or approved.

## Historical result verification

The original Step 11 result manifest records the selected-row CSV's SHA-256. That digest matches the recovered ignored file. The verifier also checks the ten freeze-bound files, original partition membership and group separation; each logged model/start serial is unique and belongs to the primary final phishing partition with the recorded group. It requires every saved outcome to be binary and every saved query count to lie inside the five-query cap. The four-cell counts below are computed from the saved rows. Original sorted connected groups, all their paired rows, multiplicity, `numpy.random.default_rng` seeds 20261123/20261124, 10,000 draws and NumPy's linear quantiles at 0.0125/0.9875 reproduce the published endpoints exactly with NumPy 2.4.4.

| Claim | Saved-observation result | Verification status |
| --- | --- | --- |
| Step 11 M–S logistic | 589 detected; 344 matched in 268 groups; coverage 58.4041%; four cells both 72, M-only 193, S-only 10, neither 69; difference **53.197674 points**; original grouped 97.5% interval **[45.786475, 60.563691] points** | **VERIFIED** for the saved five-query endpoint and interval; broader experiment **PARTIALLY VERIFIED** |
| Step 11 M–S boosting | 759 detected; 299 matched in 237 groups; coverage 39.3939%; four cells both 178, M-only 43, S-only 2, neither 76; difference **13.712375 points**; interval **[8.873720, 18.750000] points** | **VERIFIED** for the saved five-query endpoint and interval; broader experiment **PARTIALLY VERIFIED** |
| M–R logistic | Original result aggregate reports 198 matched in 75 groups, 85 M-only/2 R-only, +41.919192 points and [17.857143, 55.555556] points | **AGGREGATE-ONLY VERIFIED** arithmetic; matched rows/groups and interval **NOT REPRODUCIBLE WITH AVAILABLE ARTIFACTS** |
| M–R boosting | Aggregate reports 218 matched in 72 groups, 18 M-only/3 R-only, +6.880734 points and [0.456621, 15.923637] points | Same aggregate-only status |

For M–R, the original split is hash-bound and has 1,842 test rows in 1,232 groups. The verifier confirms its test groups were selected from the *previous* original training partition and that new split groups are disjoint. That **does not** yield the 75/72 *matched* group counts or prove campaign independence. The 200-group adequacy test fails for both models; the aggregate's logistic interval half-width is 18.849206 points (FAIL against eight) and boosting 7.733508 (PASS). The earlier study remains inadequate confirmation. No filtered case or alternate bootstrap was tried.

The Step 11 CSV records only the selected `one-coordinate/five-total-query` result and final query totals; saved V/S totals range from 2 to 5. The historical runner shows that the initial verdict was budgeted, but no per-candidate histories are retained here to independently verify every call or the published 10/20/40-query curves. The CSV also cannot independently re-establish factual source extraction, model fitting, or actual web-page function. The original NumPy/environment lock at first evaluation is unavailable; endpoint equality using NumPy 2.4.4 is evidence for this replay recipe, not proof of a perfectly restored environment.

## Separate implementation studies and chronology

The existing read-only Step 15 verifier was rerun on authorised **development** membership, scores and traces. Its derived JSON SHA-256 is `b655cbe9dc8dc3e1994a40dc2fe118478936a7cc3ccbe2028a9d313ccfd43f83`, identical to the committed audit output: 555 starts, 521 M cues/34 fallbacks, V=77, M=76, reachable=83 at five, with 1.08108-point headroom and a **failed** five-point gate. The Step 18 B checker was also rerun on saved development traces; its output declared no held-out outcomes read and matched paired V/F/R/M controls. B=77 at five is exploratory and does not repair the Step 15 gate. Neither study is a replay of a CompPhish vector result.

Step 11 freeze and result **commit ordering** is contemporaneous evidence, but first-access logs remain missing. M–R's freeze/protocol files were not independently committed before its result in the available local history; their SHA bindings establish file relationships, not a proven pre-outcome public freeze. See `artifact_recovery_report.md`. Neither Git timing nor this new manifest is a substitute for a first-access record.

## Reproduce and inspect safely

From the implementation repository root, with an authorised read-only local PoC checkout and Python 3.14/NumPy 2.4.4:

```sh
.venv/bin/python audit/verify_original_vector_saved.py \
  --poc-root '/Users/amiruushan/Documents/Final Year/FYP/New 21/fyp-poc' \
  --output /private/tmp/original_vector_verification.json
shasum -a 256 /private/tmp/original_vector_verification.json
.venv/bin/python -m unittest tests/test_original_vector_saved.py -v
```

The output must match `docs/research_upgrade/original_vector_verification.json` byte-for-byte in the same Python/NumPy environment. Its input SHA-256 values are embedded in the JSON. The verifier refuses mismatched hashes, duplicate model/start rows, cross-partition group leakage, nonbinary saved outcomes and out-of-budget query totals. Only aggregate counts and hashes are written. The historical CSV, URLs/HTML and models must not be passed as public CI fixtures or committed. To reproduce the separate Phish360 saved-evidence audit, follow the existing `docs/audit-2026-12-18-saved-evidence.md` commands with authorised local inputs; do not open held-out attack outcomes.

**Consequence for the paper:** it can now accurately state that the main five-query M–S paired estimates and grouped intervals were independently replayed from hash-bound saved observations *in an authorised local PoC checkout*. It must still disclose the restricted row input, incomplete first-access proof, unverified other budgets, M–R aggregate-only status and failed adequacy gates. It cannot claim a publicly executable full reproduction or independent dataset confirmation.
