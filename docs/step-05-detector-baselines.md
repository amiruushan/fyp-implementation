# Step 5: detector training and development baselines

Status: completed offline development analysis on 14 December 2026. The [aggregate](../data/manifests/step05_detector_baselines_aggregate.json) contains model settings, aggregate metrics, hashes, and fixed-edit counts. Model binaries, URL text, character vocabulary, and row-level scores stay in ignored local output. No method-validation or final example was fitted, selected on, or scored.

## Protocol and inputs

The command verifies the Step 4 source-derived matrix and feature-registry hashes, the pinned Python/scikit-learn/numpy/scipy/joblib environment, and the original PoC v2 model grid. It uses only the original group-separated 9,214 primary training rows and 2,303 primary development rows. Their 4,955 and 1,952 connected groups have zero overlap. Training does not read the dataset's inconsistent released feature values.

Reference logistic regression uses training-only standardization and the PoC grid of four C values. Reference gradient boosting uses the PoC six-combination depth/estimator grid. Candidate selection maximizes development average precision; thresholds are the lowest score cutoffs achieving at most 2% empirical development benign FPR. The 2% target retains the prior development-informed PoC amendment and is not a population FPR guarantee.

The proposed richer model combines the same twelve numeric source features with URL character 3–5-gram TF-IDF features. Its vectorizer is fitted on training URLs only, capped at 50,000 character n-grams. Three logistic penalty values are selected by development average precision. The **predeclared development gate** requires at least a three-percentage-point recall gain over reference boosting at the same 2% empirical FPR target, with no loss in average precision. This gate was fixed before the Step 5 run; it says nothing about independent-source generalization or edit robustness.

Run with the licensed local PoC artifacts:

```sh
.venv/bin/compphish-fyp train-detectors \
  --config configs/detector_training_v1.json \
  --poc-matrix /path/to/fyp-poc/data/processed/compphish_v4_feature_matrix.csv \
  --poc-registry /path/to/fyp-poc/data/manifests/compphish_v4_feature_registry.json \
  --poc-protocol-v2 /path/to/fyp-poc/configs/experiment_protocol_v2.json \
  --poc-model-dir /path/to/fyp-poc/data/processed/models \
  --raw-dir /path/to/compphish_v4 \
  --step04-aggregate data/manifests/step04_feature_edit_audit_aggregate.json \
  --output-dir .runs/step05-training
```

The output directory must not exist. The ignored run manifest records code revision, input and model hashes, environment, and elapsed time. The new model binaries are local because the URL character vocabulary can contain substrings of source URLs; the code and pinned inputs permit rebuilding them.

## Development results

All three thresholds produce 24 false positives among 1,223 benign development rows: **1.96% empirical FPR** (Wilson 95% interval 1.32–2.90%). The remaining 1,080 development rows are phishing. These are selection-set estimates, since this same development partition chose hyperparameters and thresholds.

| Detector | Selected setting | Detected phishing / 1,080 | Recall | Precision | Average precision | ROC-AUC | Brier score |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Reference logistic | C=10 | 592 | 54.81% | 96.10% | 0.9223 | 0.9200 | 0.1100 |
| Reference boosting | depth=3, trees=200 | 762 | 70.56% | 96.95% | 0.9582 | 0.9606 | 0.0853 |
| URL character + numeric | C=10 | 957 | **88.61%** | 97.55% | **0.9858** | 0.9855 | 0.0532 |

The richer model exceeds boosting by **18.06 recall points** and **0.0275 average-precision units** on development, so it passes the declared performance gate. It has 50,012 transformed columns and 916,736 nonzero entries in the training design matrix. The complete Step 5 fit and fixed-edit check took 15.9 seconds on the recorded local environment; the saved richer model is about 2 MB. Its ten-bin equal-width calibration error is 0.0581, compared with 0.0547 for boosting; lower Brier score does not mean every calibration measure improved. Its operating threshold is 0.4189307836 and is valid only with this fitted model and representation.

Both newly fitted reference models produce **exactly identical training and development score arrays** to the hash-verified original PoC models. Their thresholds, FPRs, and recalls match the PoC v2 record exactly. Their new joblib files have different byte hashes, so the report distinguishes functional score reproduction from byte-identical serialization. All three new model hashes appear in the aggregate; the local binaries are retained under the ignored run directory.

## Fixed source-edit sensitivity

The Step 4 sample of 100 development phishing and 100 benign records from 200 distinct groups was reconstructed by its fixed seed. Four source edits were replayed, every edited artifact was re-extracted, and each fitted model was scored once per edit. Counts below are initially detected phishing records that became negative after **that single fixed edit**. Denominators vary by detector and title eligibility. This is a development sensitivity check, not a search attack or a policy comparison.

| Edit | Logistic | Boosting | URL character + numeric |
| --- | ---: | ---: | ---: |
| Append local image | 0/59 | 2/74 | 0/85 |
| Append path segment | 0/59 | 1/74 | 0/85 |
| Append query key | 19/59 | 53/74 | 1/85 |
| Replace generic title | 3/7 | 1/6 | 1/6 |

The richer model was less sensitive to this one appended query key on the selected development sample. It was not proven robust to other queries, adaptive search, or valid functioning pages. The path edit also moved many benign examples **toward** positive verdicts (reference logistic 0→8, boosting 4→20, richer model 1→16 among 100 benign rows), showing that a source edit can change errors in either direction. URL edits recompute length, digit proportion, and entropy together, as established in Step 4.

## Decision and limits

The richer URL-character detector qualifies as the Step 5 **stronger development baseline** under the declared metric gate. It remains an offline, same-archive model. The dataset has class-specific acquisition sources and no per-row source annotations, so a source-shortcut analysis or cross-source performance claim cannot be completed from these files. Group separation controls one known form of overlap; it does not remove that source confounding. Additional source-diverse data would be required for a generalization claim.

Step 6 should implement factual cues and a capable binary-verdict-only comparator for all initially detected starts, using the source-derived inputs. The later source-edit attack must preserve collateral feature changes and report cue coverage, query cost, and detector-specific outcomes. No final comparison has been run, and the Step 5 development metrics should not be inserted into the final paper as independent test performance.
