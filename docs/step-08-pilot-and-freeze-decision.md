# Step 8: development pilot and confirmation gate

Status: **pilot complete; confirmatory freeze deferred (no-go)** on 14 December 2026. The [public aggregate](../data/manifests/step08_pilot_gate_aggregate.json) contains no row identifiers or archived source. The analysis replays the [Step 7](step-07-offline-source-attacks.md) source-edit evaluation, verifies all local traces, and resamples connected groups. It does **not** open method-validation or final outcomes.

## Candidate primary question

For a future genuinely new grouped cohort, the candidate all-start endpoint is the difference in source-edit flip success between the model-selected cue policy **M** and the trained verdict-only policy **V** at **five total binary queries**, including the initial positive verdict. Every initially detected phishing start counts, including M's no-cue fallback. The unit for uncertainty is the connected domain/template group, and both arms must share exact source candidates and budget. This is a planning definition, **not a frozen confirmatory protocol**; it was written after the development outcomes were visible. A future protocol needs new cohort membership, a source-provenance plan, a final seed rule, code/model/data hashes, and an explicit analysis freeze before any new held-out outcome is opened.

The pilot resamples whole connected groups 10,000 times with a fixed seed and computes percentile 95% intervals for the paired, row-weighted M-minus-V difference across budgets 2, 3, 5, 10, and 20. The intervals describe uncertainty under this development group's sampling model; they are not independent confirmation, nor do zero-width intervals prove equivalence beyond the tested grammar.

## Pilot evidence

| Detector | Starts / groups | M cue starts / groups | Reachable after all edits | V flips at 5 | Maximum possible extra flips over V at 5 | M minus V at 5, grouped 95% interval |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Logistic reference | 592 / 409 | 532 / 364 | 319/592 | 313/592 | 6/592 = 1.01 points | 0.00 [0.00, 0.00] points |
| Boosting reference | 762 / 527 | 428 / 309 | 615/762 | 601/762 | 14/762 = 1.84 points | +0.13 [0.00, +0.42] points |
| URL character + numeric | 957 / 647 | 798 / 535 | 35/957 | 32/957 | 3/957 = 0.31 points | +0.10 [0.00, +0.33] points |

"Maximum possible extra flips" is a deterministic headroom bound under the **current finite source grammar**: if V has already flipped a start at five queries, a cue cannot add another success; if no candidate flips it at twenty queries, no ordering can help. All candidate sets are exhausted by twenty queries. The bound is under five points for every detector, so the predeclared pilot gate for a practically meaningful positive cue effect fails. The 200-group pilot count gate passes for all three detectors, but group count does not repair the missing cohort or the low headroom.

At two total queries, M minus V is −38.51 points for logistic (grouped 95% interval −44.30 to −32.76), −25.72 for boosting (−30.98 to −20.57), and −1.36 for the richer detector (−2.23 to −0.60). By ten queries the arms converge. The full paired curves and discordance counts are in the aggregate. These outcomes point to a mismatch between the PoC-style abstract local score diagnostic and the best edit suggested by train-only binary probes. They do not show that disclosure improves a capable attacker in this source grammar.

## One hundred random seeds

The pilot repeats both R policies over 100 fixed seeds on the **same development starts**. It replays the original Step 6 seed as an integrity check, recomputes the Step 7 source candidates and thresholded model outcomes, and changes only the random feature draw. The cued feature's source-edit variant still follows the train-only binary prior. This is sensitivity to random selection, not 100 independent cohorts.

| Detector | R unrestricted flips, min–max | R distinct flips, min–max | M minus R unrestricted, min–max |
| --- | ---: | ---: | ---: |
| Logistic reference | 313–313 | 313–313 | 0.00–0.00 points |
| Boosting reference | 601–602 | 601–601 | 0.00–0.13 points |
| URL character + numeric | 32–33 | 32–32 | 0.00–0.10 points |

The original second PoC random-cue study remains separate; this analysis does not increase its 75/72 independent group counts or repair its missed precision gate.

## Gate decision

**No-go for a new confirmatory final run on the current archive.** Three independent limitations control that decision:

1. The current CompPhish archive already informed the PoC and its final evaluations. There is no newly sourced independent cohort here. Reusing an old final split would be a new same-archive exploratory analysis, not prospective confirmation.
2. The release has no per-row acquisition-source field or timestamp. Connected group separation controls known domain/template overlap, but cannot test cross-source or temporal generalization. A new cohort for a broader claim needs provenance for both classes.
3. At five queries, the train-only verdict-only attacker leaves only 0.31–1.84 percentage points of reachable headroom. A positive cue-risk claim of at least five points is impossible under the current candidate grammar and starts, regardless of cue policy.

This no-go does not erase the development finding. It means the new implementation should be presented as an **exploratory, offline, source-edit sensitivity study** unless an independently sourced cohort and a more informative attack grammar are obtained. A functioning-page or live evasion claim would require separate functionality evidence. A negative or equivalence claim also needs independent confirmation; the narrow development intervals alone are insufficient.

The proposed minimax cue selector is deferred: the Step 6 grammar has at most two editable features in one family, and these pilot results do not supply the diverse support or independent risk estimates required by the roadmap. The exact institutional ethics decision and scope of the proposed extension still need verification before a paper states an approval claim.

## Reproduce

The runner requires the local ignored Step 7 trace file and the same hashed source/model inputs used by Step 7. It refuses a changed trace hash or any config permitting method-validation or final access.

```sh
PYTHONPATH=src .venv/bin/python -m compphish_impl pilot-gate \
  --config configs/step08_pilot_gate_v1.json \
  --step03-aggregate data/manifests/step03_data_audit_aggregate.json \
  --step06-aggregate data/manifests/step06_cue_interface_aggregate.json \
  --step07-aggregate data/manifests/step07_offline_source_attacks_aggregate.json \
  --step07-traces /path/to/step07-local-output/attack_traces.jsonl \
  --step07-config configs/attack_development_v1.json \
  --poc-matrix /path/to/fyp-poc/data/processed/compphish_v4_feature_matrix.csv \
  --poc-registry /path/to/fyp-poc/data/manifests/compphish_v4_feature_registry.json \
  --step05-aggregate data/manifests/step05_detector_baselines_aggregate.json \
  --step06-plans /path/to/step06-local-output/paired_plans.jsonl \
  --model-dir /path/to/step05-local-output/models \
  --raw-dir /path/to/compphish_v4 \
  --output-dir .runs/step08-pilot
```

The output directory must not exist. The local manifest records the input/output hashes, environment, code revision, elapsed time, and machine-specific paths. The public aggregate records all 100 seed counts, budget curves, grouped intervals, and explicit gate states. A second pilot run reproduced the aggregate exactly.

## Next decision

The researcher can either obtain a licensed, independently sourced URL/HTML cohort with acquisition metadata and a defensible source-edit/functionality protocol, then create a **new prospective freeze**; or proceed to the Step 9 manuscript audit and present the implementation as exploratory evidence that the original abstract cue advantage does not carry over to this trained binary-only, source-edit setting. In either route, keep both PoC studies and this development pilot in separate tables and verify paper front matter and ethics statements against primary records.
