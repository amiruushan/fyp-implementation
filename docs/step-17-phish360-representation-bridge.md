# Step 17: Phish360 development representation bridge

**Status (15 December 2026): completed as an exploratory mechanism diagnostic.** The [pinned configuration](../configs/phish360_representation_bridge_v1.json) and [public aggregate](../data/manifests/step17_phish360_representation_bridge_aggregate.json) compare three representations of the **same Step 15 source-edit candidates** on the same detected development phishing starts. This does not reproduce the PoC's different abstract candidate grammar or authorize a held-out attack run.

## Controlled comparison

For each candidate, the evaluator constructs three model inputs:

1. **Target-only numeric:** replace only the candidate's intended numeric feature by the value obtained from its source edit; keep every other numeric feature and the original URL text.
2. **Re-extracted numeric:** use all twelve features re-extracted from the edited URL/HTML; keep the original URL text for the URL-character branch.
3. **Full source:** use all re-extracted numeric features and the edited URL text, exactly as in Step 15.

The candidate IDs and edited target values, initially detected starts, six cue arms, 2/3/5/10/20 total-query budgets, Step 15 factual cues, and the binary-only prior fitted on 300 training groups are held fixed. The prior is **not refitted** to either counterfactual representation. Each simulated oracle reveals only a binary verdict to the attacker. The target-only representation is a paired ablation of Step 15's candidate grammar, **not** the PoC's original train-quantile abstract attack. The Phish360 held-out partition is never read or scored.

Before the bridge was accepted, the runner recomputed the entire Step 15 development attack, matched its published aggregate and private trace hash, and required the full-source branch to replay every Step 15 arm/budget count. The independent bridge checker then matched all **35,610 full-source query histories** to Step 15 exactly and recomputed **106,830 bridge trace rows** across **17,805** paired model/start/budget/representation sets. Raw URLs, HTML, model binaries, and row-level traces remain local.

## Results

| Detector | Representation | Starts reachable by any candidate | V flips / starts at 5 | M flips / starts at 5 |
| --- | --- | ---: | ---: | ---: |
| Logistic, 12 features | Target only | 28/256 | 27/256 | 26/256 |
|  | Re-extracted numeric | 28/256 | 26/256 | 26/256 |
|  | Full source | 28/256 | 26/256 | 26/256 |
| Boosting, 12 features | Target only | 105/376 | 105/376 | 105/376 |
|  | Re-extracted numeric | 127/376 | 124/376 | 124/376 |
|  | Full source | 127/376 | 124/376 | 124/376 |
| URL-character + numeric | Target only | 5/555 | 5/555 | 5/555 |
|  | Re-extracted numeric | 6/555 | 1/555 | 2/555 |
|  | Full source | 83/555 | 77/555 | 76/555 |

For the URL-character detector's **5,017 paired candidate instances**, target-only numeric edits flip 24, all re-extracted numeric features with original URL text flip 13, and the full-source inputs flip 177. Moving from re-extracted numeric to full source adds **164 flip verdicts and loses none**: 161 among query edits and three among path edits. Thus edited URL text is the dominant source of flips under this grammar and model. This is a controlled input-ablation finding; it does not imply those edits would create functioning webpages. For the two numeric-only detectors, re-extracted numeric and full source verdicts are identical, as expected. Re-extracting collateral numeric features changes candidate verdicts for both baselines: boosting gains 86 and loses 32 flip verdicts compared with target-only; logistic gains four and loses 15.

The first-query records provide a search-order explanation for the stronger model. V tries a query edit on **540/555** starts and flips 73 on that first candidate. M tries path on 344, image on 161, and title on 16, with zero, two, and zero first-candidate flips respectively; on the 34 no-cue fallback starts it follows V, tries a query edit, and flips 11. Step 15's local M diagnostic holds URL characters fixed, so it selected no query cue even though changed URL characters made query edits the most fruitful under full-source scoring. At five queries the full-source V/M counts remain 77/76, and their order converges by ten queries at 83/83.

The target-only five-query M-minus-V contrast is also **zero** for the stronger model; the bridge therefore does **not** demonstrate that source realizability alone caused the PoC's large M advantage to disappear. The PoC used different detectors, cohorts, candidate values, and attacker policies. The bridge supports a narrower statement: in the Phish360 URL-character model, the numeric-only local cue diagnostic is poorly aligned with the effect of edited URL text, while a source-trained binary prior prioritizes the query edits that most often flip this model. All grouped intervals in the aggregate are descriptive development intervals, not confirmation or proof of a general null effect.

## Decision and reproduce

Step 15's five-point reachable-headroom gate remains failed. This post hoc development diagnostic does not repair it, create a new confirmatory question, or justify opening reserved held-out attack outcomes. It strengthens the paper's explanation of the observed mechanism only within the declared grammar and development cohort.

With the pinned local raw files, Step 14 artifacts, Step 15 private traces, and optional Phish360 dependency available, run from the repository root into a new ignored directory:

```sh
PYTHONPATH=src .venv/bin/python -m compphish_impl run-phish360-representation-bridge \
  --config configs/phish360_representation_bridge_v1.json \
  --step15-config configs/phish360_dev_attacks_v1.json \
  --step14-aggregate data/manifests/step14_phish360_detector_training_aggregate.json \
  --step15-aggregate data/manifests/step15_phish360_dev_attacks_aggregate.json \
  --step15-traces .runs/step15-phish360-dev-attacks-clean/private_attack_traces.jsonl \
  --poc-registry /path/to/fyp-poc/data/manifests/compphish_v4_feature_registry.json \
  --feature-cache .runs/step14-phish360-detectors-clean/private_train_dev_features.jsonl \
  --development-scores .runs/step14-phish360-detectors-clean/private_development_scores.jsonl \
  --model-dir .runs/step14-phish360-detectors-clean/models \
  --phish .runs/step10-phish360/Phish360_phish.parquet \
  --output-dir .runs/step17-phish360-representation-bridge-recheck
```

The private-trace SHA-256 is recorded in the aggregate. The first run and a rerun with added descriptive first-query counts had identical attack outcomes and private trace hashes. Only the first-query summary field changed. The test suite checks construction of the three inputs, group resampling, and refusal to change the data split or binary-prior policy. The next paper revision should use this diagnostic without describing it as a controlled comparison with the original PoC protocol.
