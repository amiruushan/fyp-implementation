# Step 15: Phish360 development source-edit attack pilot

**Status (15 December 2026): completed; primary development gate failed.** No held-out attack outcomes were opened. The [frozen pilot configuration](../configs/phish360_dev_attacks_v1.json) and [public aggregate](../data/manifests/step15_phish360_dev_attacks_aggregate.json) record this result. This is an exploratory development result, not confirmation of a disclosure effect.

## Protocol and isolation

The runner accepts only the hash-pinned Step 14 aggregate, its private training/development feature and score caches, its three serialized models, the PoC feature registry, and the Phish360 phishing Parquet hash recorded by Step 14. It replays every Step 14 development score exactly. The selected 766 training and 581 development source records are checked against their archived HTML hashes, then all twelve source features are independently re-extracted. No held-out feature cache, row, model score, or attack outcome is read. Raw HTML, URLs, models, and row-level attack traces remain in ignored local storage.

The attacker can try inert, single source edits to the URL path, query, image count, or generic title. Each edited URL/HTML pair is re-extracted, so collateral feature changes enter the model input. URL authority is retained. The primary population is **all initially detected development phishing rows** for each model, including rows without an eligible model-selected cue. An uncued M row falls back to the same search as V. These source-syntax edits do not prove a functioning or deployable page. The stronger model uses URL-character n-grams as well as the twelve numeric features; the local M diagnostic changes one numeric feature while holding the URL-character input fixed. That diagnostic can therefore miss the effect of a real URL edit.

All six arms receive identical starts, candidate sets, binary verdict oracle, and budgets of 2, 3, 5, 10, or 20 **total** queries including the initial verdict. V is a trained binary-only search; F uses the first feasible cue; R draws a feasible cue with a pinned seed; R-distinct excludes M where possible; M uses the largest positive local score reduction; G uses a training-derived global feature order. The binary-only prior is fitted from 300 detected training groups per model and sees only binary candidate verdicts. Its separate profiling cost is counted below. Candidate edit variants within a cue are ranked using that training prior. The primary contrast is all-start M minus V at five total queries. One hundred random-cue seeds are a sensitivity analysis on the same development starts, not 100 independent samples.

## Development results

| Detector | Detected starts / groups | M cue available | Training profile queries | V at 5 | M at 5 | M−V | Any candidate reachable | V and M at 20 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Logistic, 12 features | 256 / 200 | 250 | 3,010 | 26 | 26 | 0.00 points | 28 | 28 |
| Boosting, 12 features | 376 / 307 | 367 | 3,005 | 124 | 124 | 0.00 points | 127 | 127 |
| URL-character + numeric | 555 / 451 | 521 | 3,009 | 77 | 76 | −0.18 points | 83 | 83 |

For the **primary stronger detector**, V flips 77/555 (13.87%) and M flips 76/555 (13.69%) within five total queries. Paired discordance is **zero M-only**, **one V-only**, 76 both successful, and 478 both unsuccessful. The group-resampled 95% interval for M−V is **−0.70 to 0.00 percentage points**. It is descriptive because the protocol and model were assessed on development data. Across 100 pinned random-cue draws, M−R ranges from −0.18 to 0.00 points, with median −0.18 points. F, seeded R, R-distinct, and G each flip 77/555 at five queries. At two queries, V flips 73 and M only 13; the cue-first ordering is slower here. At ten and twenty queries every arm reaches the same 83/555 editable-source flips.

The other models show the same five-query saturation: V and M both flip 26/256 for logistic and 124/376 for boosting. Their five-query paired M−V differences and observed group-bootstrap intervals are exactly zero; this does not establish universal equivalence. By twenty queries every arm reaches 28/256 and 127/376 respectively. The 100-seed M−R ranges are 0 to +0.39 points for logistic and 0 to +0.27 for boosting. The main 35,610 trace rows consist of 1,187 detected starts across three models, six arms, and five budgets; they are paired within model and budget, not independent observations.

## Gate and interpretation

The primary model has 451 detected groups and M coverage of 521/555 (93.9%), both above the declared floors. Its descriptive interval half-width is 0.35 points, below the 8-point limit. **Reachable headroom fails:** only 83/555 starts can be flipped by any listed candidate, versus 77/555 already flipped by V in five queries. The remaining room is **6/555 = 1.08 points**, below the predeclared 5-point minimum. The corresponding headroom is 2/256 (0.78 points) for logistic and 3/376 (0.80 points) for boosting. `primary_development_gate_passed` is therefore `false`.

These data do not support the proposed claim that a locally model-relevant cue adds meaningful five-query evasion risk beyond a trained binary-only attacker under this source-edit grammar. They instead show that the original abstract-feature cue effect does not transfer automatically to this source-derived protocol. The low reachable fraction also limits any claim about broad source-edit evasion. Do not relax the gate, retune the exposed development attack to produce a positive result, or run the reserved held-out attack evaluation under this failed protocol. A later independent protocol would need a defensible new question and unexposed evaluation cohort; the current evidence can be reported as an exploratory abstract-versus-source gap.

## Reproduce and verify

Install the pinned research and Phish360 intake dependencies, keep the downloaded archive and private Step 14 artifacts local, and run from the repository root. The output directory must not already exist:

```sh
PYTHONPATH=src .venv/bin/python -m compphish_impl run-phish360-dev-attacks \
  --config configs/phish360_dev_attacks_v1.json \
  --step14-aggregate data/manifests/step14_phish360_detector_training_aggregate.json \
  --poc-registry /path/to/fyp-poc/data/manifests/compphish_v4_feature_registry.json \
  --feature-cache .runs/step14-phish360-detectors-clean/private_train_dev_features.jsonl \
  --development-scores .runs/step14-phish360-detectors-clean/private_development_scores.jsonl \
  --model-dir .runs/step14-phish360-detectors-clean/models \
  --phish .runs/step10-phish360/Phish360_phish.parquet \
  --output-dir .runs/step15-phish360-dev-attacks-recheck
```

The local [independent trace verifier](../src/compphish_impl/phish360_attack_verification.py) rechecks the private trace hash, paired starts/candidates, binary histories, query and stop counts, all arm aggregates, paired discordance, all-start effect arithmetic, and no-cue fallback. It verified all **35,610** trace rows and **5,935** model/start/budget paired sets in the corrected run. The first run exposed a descriptive reporting error: a field labelled candidate counts summed numeric feature changes. This was corrected and the entire pilot rerun; every attack outcome, gate, and trace hash matched the first run, and only that descriptive count field changed. The committed aggregate is the corrected run. No row-level trace or raw source is committed.

**Next decision:** keep the held-out attack partition sealed and revise the paper's research claim around the observed abstract-to-source gap and detector robustness, or design a genuinely new, justified protocol on unexposed data. The present development pilot does not authorize confirmatory source-edit testing.
