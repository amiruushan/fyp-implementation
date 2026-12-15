# Step 14: Phish360 train/development detector pilot

**Status (15 December 2026): completed on v2 grouped training/development data.** The predeclared reference and stronger-detector point gates pass on development. This authorizes a development-only source-edit and attacker-headroom pilot, **not** a held-out attack run or a claim of cross-source generalization.

## Protocol and input isolation

The [versioned training configuration](../configs/phish360_detector_training_v1.json) pins the Step 13 v2 membership, the twelve PoC source-feature names and order, three model grids, a 2% development false-positive target, a 1,000-replicate group bootstrap, and development feasibility gates. The trainer reads only `Class`, `URL`, and `full_html` from the author-published Parquet files. `Class` supplies the target; the model inputs are the twelve features recomputed from URL/HTML, plus URL character n-grams in the stronger model. Label-coded `folder_name`, `dataset_name`, `brand`, `image_path`, and other collection fields are never loaded as model inputs.

All preprocessing, URL vocabulary fitting, and classifier fitting use **6,014 training rows in 4,991 groups**. Development has **1,859 rows in 1,606 separate groups** (1,177 legitimate, 682 phishing). Candidate hyperparameters are selected by development average precision. Each selected model is refit on training only, then its operating threshold is chosen from development benign scores to attain no more than 2% *observed* development FPR. The reserved 2,058-row held-out partition is skipped before source-feature conversion or model scoring. No attack outcome is computed here.

The [aggregate](../data/manifests/step14_phish360_detector_training_aggregate.json) records input hashes, selected parameters, all grid scores, operating thresholds, row and group denominators, calibration, scheme strata, model hashes, and private feature/prediction-file hashes. Model binaries, row-level scores, URLs, and source-feature cache stay in ignored `.runs/` storage.

## Development results

| Model | Selected setting | AP | ROC-AUC | Detected phishing / 682 | Recall | False positives / 1,177 | FPR | Detected phishing groups |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Logistic regression, 12 features | C=10 | 0.827 | 0.888 | 256 | 37.5% | 23 | 1.95% | 200 |
| Gradient boosting, 12 features | depth=3, 200 trees | 0.889 | 0.930 | 376 | 55.1% | 23 | 1.95% | 307 |
| URL-character + 12 features | C=10, character 3–5 grams | 0.969 | 0.980 | 555 | 81.4% | 23 | 1.95% | 451 |

The stronger model exceeds boosting by **26.25 recall percentage points** and **0.0800 AP** on the same development population. At their separately chosen 2%-target thresholds, the paired phishing discordance is 205 stronger-only detections versus 26 boosting-only, with 350 detected by both and 101 by neither. A group-resampled 95% interval for the recall difference is **+21.5 to +30.6 points**. Because model settings and thresholds were selected on this same development set, that interval is descriptive after selection, not a confirmatory interval or a held-out result.

The development point FPR is 23/1,177 for all three models. The stronger model's 95% group-bootstrap FPR interval is approximately **1.1%–3.0%**; therefore the observed 1.95% does not establish a population FPR below 2%. Its HTTP/HTTPS FPRs are 14/697 (2.01%) and 9/480 (1.88%), while boosting's are 7/697 (1.00%) and 16/480 (3.33%). The [aggregate](../data/manifests/step14_phish360_detector_training_aggregate.json) gives corresponding recall denominators and intervals. Three training rows triggered an XML-parsed-as-HTML warning under the pinned extractor; none did so in development. Those rows were retained and their parser behavior is a documented source-quality limit.

## Gate and limits

The declared reference gate requires boosting recall of at least 50% at the development FPR target and 200 detected phishing groups; observed values are 55.1% and 307. The declared stronger-model gate requires at least three recall points and nonnegative AP gain over boosting; both point gates pass. This supports the next **development-only** source-edit and trained binary-only attacker pilot. It does not establish that a disclosure cue adds risk beyond the binary-only comparator or that the source edits are functional webpages.

The stronger model's training AP is approximately 1.000 versus 0.969 on development. Group separation reduces exact campaign leakage, but URL character patterns could still reflect collection and source differences. The archive has no row-level feed or collection date, and the content similarity screen is not exhaustive. These data do not justify temporal, source-independent, or deployed-detector claims. A later confirmatory protocol must remain contingent on development attack headroom, cue coverage, group precision, and source-edit validity.

## Reproduce and verify

Install the pinned `research` and `phish360-intake` dependencies, keep the raw files private, and run from the repository root:

```sh
PYTHONPATH=src .venv/bin/python -m compphish_impl train-phish360-detectors \
  --config configs/phish360_detector_training_v1.json \
  --intake-config configs/phish360_intake_v1.json \
  --cohort-aggregate data/manifests/step13_phish360_regroup_aggregate.json \
  --membership .runs/step13-phish360-regroup-v2/private_membership.jsonl \
  --poc-registry /path/to/fyp-poc/data/manifests/compphish_v4_feature_registry.json \
  --legit .runs/step10-phish360/Phish360_legit.parquet \
  --phish .runs/step10-phish360/Phish360_phish.parquet \
  --output-dir .runs/step14-phish360-detectors-recheck
```

The output directory must not exist. The local model binaries and private development scores were loaded independently after training: all three model hashes matched, their scores replayed exactly, and their TP/FP, AP, and ROC-AUC matched the aggregate. The targeted tests reject collection metadata or held-out access, show that held-out HTML is skipped, and check deterministic group-bootstrap and paired-discordance arithmetic. A clean rerun at code commit `2a85f2a4f89309af3c1a3ede3a557ed536a1e11e` reproduced the published aggregate byte-for-byte and all three model hashes; its run manifest reports `dirty: false` and zero held-out rows scored.

**Next step:** run a predeclared development-only source-edit pilot against all three fitted detectors, including a trained binary-only comparator and all-start policy coverage. Stop before any held-out attack evaluation unless that pilot passes its headroom, precision, and edit-validity gates.
