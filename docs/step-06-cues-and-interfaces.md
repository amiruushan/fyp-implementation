# Step 6: factual cues and shared verdict-only interface

Status: completed development cue audit on 14 December 2026. The [aggregate](../data/manifests/step06_cue_interface_aggregate.json) contains counts, fixed global rankings, and hashes only. Row-level paired plans remain in the ignored local run directory. No real binary-query attack, method-validation result, or final result was produced in this step.

## Implemented policy

The source-edit grammar is limited to the four Step 4 edits: append a URL path segment, append a query key, append a local data-URI image, or replace a missing/generic title. These directly change path slash count, distinct query-key count, image count, and the missing/generic-title flag, respectively. Every candidate is formed from archived URL/HTML and all twelve features are re-extracted. Its collateral feature changes are retained in the source candidate. The policy does not expose hostname, HTTPS, forms, or active event-handler edits as if they were independently feasible.

Each cue states a verified fact about the original archived artifact. The model-selected cue **M** chooses the editable feature with the largest positive reduction in the detector score when that one numeric coordinate is replaced by its training median or mode. This is the PoC-style *abstract local diagnostic*, limited to source-editable targets; the attacker never receives the score. For the URL-character model, the diagnostic holds the original URL-string branch fixed while changing the numeric branch. It is therefore not the score change caused by the actual URL edit, a SHAP value, or a causal page explanation.

The arms on every initially detected development phishing start are:

| Arm | Cue rule | If no cue is available |
| --- | --- | --- |
| V | Verdict only | Use the binary-only prior order |
| F | First feasible feature in frozen registry order | Use the binary-only prior order |
| R unrestricted | One seeded draw from all feasible features; may equal M | Use the binary-only prior order |
| R distinct | One seeded draw excluding M when M exists; otherwise an unrestricted draw | Use the binary-only prior order |
| M | Largest positive local diagnostic among feasible features | Use the binary-only prior order |
| G | Highest fixed global rank among feasible features | Use the binary-only prior order |

The global ranking is learned once per detector from **detected training phishing rows** using the mean signed abstract diagnostic reduction. It does not use any development row for ranking and reveals no local model score. F and G are separate lower-information disclosure comparators; neither is presented as a matched substitute for the old same-family PoC arms. Random policies are one fixed seed at this stage; repeated seeds and uncertainty belong in a later protocol.

Every arm receives the **same source candidate set and initial positive verdict** for a given start. `run_binary_search` counts the initial verdict within the budget, passes only Boolean results to its prior, supports history-dependent ordering after failed queries, and rejects a continuous-score oracle response. The cue changes first-candidate priority only. This interface was tested with synthetic oracles; a capable prior fitted from train-only binary probes and real attack traces are Step 7 work.

## Development audit

The command rechecked all twelve source facts against archived HTML for **980 unique development records** that were initially detected by at least one of the three Step 5 detectors. These generated **2,311 paired arm plans**: 592 logistic, 762 boosting, and 957 URL-character-plus-numeric starts. All plans passed the shared-candidate-set check. Every start has three source-edit candidates; 57, 58, and 71 starts, respectively, also have a title edit.

| Detector | Initially detected phishing starts | M factual cue | M no-cue fallback | F, G, and both R policies with cue |
| --- | ---: | ---: | ---: | ---: |
| Reference logistic | 592 | 532 (89.9%) | 60 | 592 each |
| Reference boosting | 762 | 428 (56.2%) | 334 | 762 each |
| URL character + numeric | 957 | 798 (83.4%) | 159 | 957 each |

The model-selected cue chose **zero query-key features** in all three detectors. This is materially different from the Step 5 fixed source-edit sensitivity, where adding one query key flipped 19/59 detected logistic and 53/74 detected boosting records in the 200-row development probe. The abstract median-replacement diagnostic is therefore visibly misaligned with that source edit on some records. This does not predict the result of a bounded attacker; Step 7 must evaluate the actual source candidates and binary-query costs.

Only the URL-structure family has two directly probed editable features. With the seeded four-family assignment, just 133/592 logistic, 181/762 boosting, and 222/957 richer-model starts have two feasible cues in their assigned family. A same-family M-versus-random test over this grammar would have narrow coverage and little meaningful local choice; it is **not** a primary contrast in the redesigned study. The all-start M policy and its matched binary-only comparator are the intended later estimand, with explicit no-cue fallback.

## Reproduce

The Step 5 local model binaries are required and checked by SHA-256 against the public Step 5 aggregate:

```sh
.venv/bin/compphish-fyp audit-cues \
  --config configs/cue_interface_v1.json \
  --poc-matrix /path/to/fyp-poc/data/processed/compphish_v4_feature_matrix.csv \
  --poc-registry /path/to/fyp-poc/data/manifests/compphish_v4_feature_registry.json \
  --step05-aggregate data/manifests/step05_detector_baselines_aggregate.json \
  --model-dir /path/to/step05-local-output/models \
  --raw-dir /path/to/compphish_v4 \
  --output-dir .runs/step06-cues
```

The output directory must not already exist. The ignored run manifest records the code revision, source/model hashes, environment, elapsed time, aggregate hash, and row-plan-log hash. The committed aggregate contains no raw URL, HTML, row identifier, per-row cue, or attack outcome.

## Exit and next decision

Cue facts, eligibility, arm pairing, abstention, and verdict-only feedback rules are implemented and audited on development data. The binary-only attack **interface** is ready; its trained prior and actual attack comparison are not. Step 7 should fit a capable query-only ordering from training-group binary probes, evaluate the same source candidates under common query budgets on development groups, and inspect saturation and cue coverage before any prospective freeze. The current CompPhish archive remains class-source confounded; no independent-source evidence or functioning-page evasion is claimed.
