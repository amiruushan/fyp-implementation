# Step 7: bounded offline source-edit attacks

Status: completed on 14 December 2026. This is **development-only exploratory evidence**. The [public aggregate](../data/manifests/step07_offline_source_attacks_aggregate.json) has counts and input hashes. The 69,330 row and arm trace records, raw URLs, archived HTML, and model binaries remain in ignored local output. Method-validation and final groups were not scored.

## Attack design

The Step 6 source grammar had only three or four candidate edits per start. At five total queries, including the initial verdict, that nearly exhausted the grammar, so cue priority could have little effect. Step 7 expands the grammar to nine candidates per start, or ten when a generic/missing title is editable. Each candidate is a **single independent edit of the original archived URL or HTML**: one of three appended path suffixes, one of three new query keys, one to three local data-URI images, or one replacement title. A query candidate is skipped if its key already exists. The URL authority and scheme are preserved, all twelve features are re-extracted from edited source, and target and collateral feature deltas are logged. No network request is made. URL path edits may name routes that do not exist; parser-valid source changes do not establish functioning page evasion.

For each detector, the verdict-only baseline **V** first profiles 300 distinct detected phishing *training groups*. It submits the original verdict and every source candidate to a binary oracle, then estimates each candidate's flip probability with beta(1,1) smoothing. It conditions on three visible properties of the original artifact: whether it has a query, whether it has images, and whether URL length exceeds the training median. After a failed development query, it uses train profiles with the same failed-query history; if fewer than 20 profiles match, it backs off to the full training pool. It receives no model probability, gradient, coefficient, or local score. This is a trained binary-only ordering, not an optimal black-box attack. Its **training probe cost is counted separately** from the per-start development budget.

The six frozen Step 6 arms keep their cue identities. V has no cue; F is first feasible, R unrestricted is one seeded feasible feature, R distinct excludes M when possible, M is the largest positive abstract local score reduction, and G is a train-global rank. Each cued arm first tries the variant of its feature with the largest **train binary prior** probability, then uses the same history-aware prior as V. If M has no cue, it exactly follows V. Every arm gets the identical source candidate set, initial positive verdict, and query budget. Budgets 2, 3, 5, 10, and 20 include the initial verdict. The evaluator batches model scores only to form the binary oracle; scores never enter the attacker interface. The public aggregate's paired comparisons use **all initially detected development phishing starts**, including M no-cue fallback.

## Observed development results

| Detector | Starts / groups | M cue coverage | Train profiling queries | Source candidates |
| --- | ---: | ---: | ---: | ---: |
| Logistic reference | 592 / 409 | 532 / 592 | 3,027 | 535 starts with 9; 57 with 10 |
| Boosting reference | 762 / 527 | 428 / 762 | 3,026 | 704 with 9; 58 with 10 |
| URL character + numeric | 957 / 647 | 798 / 957 | 3,018 | 886 with 9; 71 with 10 |

At the historical five total query budget:

| Detector | V flips | M flips | M minus V | M only / V only | Mean queries V / M |
| --- | ---: | ---: | ---: | ---: | ---: |
| Logistic reference | 313/592 (52.87%) | 313/592 (52.87%) | 0.00 points | 0 / 0 | 3.44 / 3.84 |
| Boosting reference | 601/762 (78.87%) | 602/762 (79.00%) | +0.13 points | 1 / 0 | 2.69 / 2.94 |
| URL character + numeric | 32/957 (3.34%) | 33/957 (3.45%) | +0.10 points | 1 / 0 | 4.90 / 4.92 |

At two total queries, V flips 299/592 logistic starts versus M's 71/592, 570/762 boosting starts versus M's 374/762, and 28/957 richer-model starts versus M's 15/957. The corresponding M-only / V-only discordances are 5/233, 28/224, and 2/15. The train prior usually tries a query edit first; M often prioritizes image, path, or title cues. Thus the local numeric diagnostic does **not** identify the most effective source edit in this grammar. At three queries M minus V is −1.35, +1.05, and −0.21 points, respectively. By ten queries all arms have the same success count for each detector: 319/592, 615/762, and 35/957; at 20 they still agree. These are paired deterministic development outcomes, without a confirmatory interval or independent cohort.

The richer detector's low flip rate under this limited grammar is evidence only about these **archived, parser-expressible edits**. The two 12-feature references remain fragile to new query keys, but a query appended to an archived URL has not been checked against a live service. The CompPhish archive has class-source confounding. This comparison cannot establish functional phishing-page evasion, deployment query economics, human response to cues, or cross-source generalization. The earlier abstract-vector PoC remains a separate study and is not pooled here.

## Integrity and reproduction

The runner hashes the Step 5 and Step 6 aggregate inputs, model binaries, source archive, feature matrix, registry, and frozen row plans. It rechecks every used source against its archived HTML hash and its twelve original matrix features. It uses 676 distinct train sources and 980 distinct development sources. The local trace records every attempted edit, binary verdict, source-feature deltas, raw feature L1 change, URL and HTML length change, query count, stop reason, seed, and process CPU seconds. All 69,330 traces passed an independent checker for budgets, shared candidates, paired arithmetic, source of success, and M's no-cue replay. A second full run reproduced every aggregate count and row outcome after excluding CPU timing.

```sh
PYTHONPATH=src .venv/bin/python -m compphish_impl run-dev-attacks \
  --config configs/attack_development_v1.json \
  --poc-matrix /path/to/fyp-poc/data/processed/compphish_v4_feature_matrix.csv \
  --poc-registry /path/to/fyp-poc/data/manifests/compphish_v4_feature_registry.json \
  --step05-aggregate data/manifests/step05_detector_baselines_aggregate.json \
  --step06-aggregate data/manifests/step06_cue_interface_aggregate.json \
  --step06-plans /path/to/step06-local-output/paired_plans.jsonl \
  --model-dir /path/to/step05-local-output/models \
  --raw-dir /path/to/compphish_v4 \
  --output-dir .runs/step07-attacks
```

The output directory must not exist. The local `run_manifest.json` includes elapsed time, full input and output hashes, environment, and machine-specific paths. The public aggregate omits row identifiers and edited source. Independently check the local aggregate and trace log with:

```sh
PYTHONPATH=src .venv/bin/python -m compphish_impl verify-dev-attacks \
  --aggregate .runs/step07-attacks/aggregate.json \
  --traces .runs/step07-attacks/attack_traces.jsonl
```

## Next decision

Step 8 should **not** freeze the original positive M-versus-weak-comparator claim. These development results give essentially no five-query M advantage over a trained binary-only attacker and a strong reduction in reachable flips for the richer detector. Before any new final run, decide whether the publishable contribution is a measured mismatch between abstract cue relevance and source-edit risk, or whether a new, independently sourced cohort and more realistic source-edit grammar are needed. Predeclare an all-start contrast, query budget, uncertainty target, group unit, random-seed policy, and no-go gates before opening method-validation or final outcomes.
