# Step 18: bounded factual-cue development result

**Status: exploratory development study complete; no-go for confirmation under this protocol.** The prospective Step 18 development design was committed at `aa51ef3efcec3da442a451c1aa9badca6623933b` before this run. It was designed after Step 15 and Step 17 development outcomes were visible, so this is not an independent test or a new frozen confirmation. No Phish360 held-out attack outcome was read or scored. The public [aggregate](../data/manifests/step18_phish360_bounded_cue_development_aggregate.json) is SHA-256 `0125207ddbea67c4ce4c2e5f83b8bb1c2377b0b25cb82361cb8dc56717f2a383`; the private 2,775-row B trace stays in ignored `.runs` (SHA-256 `21eddce9f6895fafc5bb9c01743a659d5bb63249c9b7b5d85f33f9a74a0a443b`). The clean run manifest is SHA-256 `0d44bad2cc77587a6337907b4e6fd611c992f914198707da26981ef6906244e8` and records Python 3.14.5, NumPy 2.4.4, PyArrow 23.0.1, scikit-learn 1.8.0 and the other pinned packages. The first launch stopped before output because PyArrow was absent; the pinned package was installed into `.venv`, then the same code and config ran successfully.

## Reused components and extension

The runner reuses Step 13's connected-group membership, Step 14's trained URL-character-plus-numeric detector and saved development scores, Step 15's hash-pinned source proposal generator and candidate grammar, `_fact` source-factual cue check, train-only binary profiles and prior, `make_plan`, `run_binary_search`, group bootstrap, and provenance helpers. It first reproduced the **entire Step 15 aggregate and trace hash**. New code consists of the Wilson-bound training-risk selector, B policy evaluation, all-start/matched analysis and private B trace; the separate `audit/verify_bounded_cue.py` reads saved B and control traces without model calls.

The Step 15 feature registry was loaded only as a hash-pinned dependency, SHA-256 `490016329c52db7016477cd3a8f0bd5946e7e86b8a31a737b843af78d88acbb4`, from the existing local file. This did **not** use `fyp-poc` as the source of outcomes or change that repository. Raw Phish360 class Parquet and local model files remain ignored and unredistributed. B's risk estimator uses full-source **training binary outcomes**, including edited URL characters, rather than Step 15's numeric-only local score diagnostic. Its Wilson upper bound is an empirical proxy for the finite source grammar, not proof of safety or recipient benefit.

## Matched development outcomes

All five arms used the same 555 initially detected development phishing starts in 451 connected groups, the same 5,017 source candidate instances, the same V prior, and total budgets that include the initial positive verdict. No candidate changed URL scheme or authority; all source features were re-extracted. Of 5,017 candidate instances, 3,328 changed an additional numeric feature and 3,328 changed URL length. The source records were handled as inert text, without rendering, visiting a site, or verifying phishing functionality.

| Arm | Cues on all 555 starts | Flips at 2 queries | Flips at 5 queries | Flips at 20 queries |
| --- | ---: | ---: | ---: | ---: |
| Trained binary-only V | 0 | 73 | 77 | 83 |
| First-available F | 555 | 3 | 77 | 83 |
| Seeded random R | 555 | 23 | 77 | 83 |
| Numeric-score selected M | 521; 34 V fallbacks | 13 | 76 | 83 |
| New bounded factual B | 555; 0 abstentions | 1 | 77 | 83 |

The F, R, M and V counts come from the hash-pinned [Step 15 aggregate](../data/manifests/step15_phish360_dev_attacks_aggregate.json); Step 18 independently checked its private trace hash, every comparator start/candidate set and paired B/control outcomes.

At five queries B and V are identical on all starts: 77 both successful and 478 both unsuccessful. B and F/R are also identical at that budget. Against M, 76 were both successful, **one was B-only**, none M-only, and 478 both failed. The all-start B−M difference is **+1/555 = +0.18 percentage points of attacker success**, with descriptive connected-group 95% interval **[0, +0.55] points** (1,000 draws, seed 20261218). A positive B−M value means B performed *worse* than M on this attack endpoint. B−V is zero at five queries, with a zero-width observed development interval. On the 521 starts cued by both B and M, the B−M difference is +0.19 points across 426 groups; this subset is secondary, not the policy population. At two queries B succeeds on only 1/555 versus V's 73/555, so cue-first ordering imposes a large early search cost in this grammar. All arms converge by 20 queries. These data do not establish a protective advantage for B or general equivalence.

B selected the URL path-slash cue on 387 starts and HTML image-count cue on 168. The train-only bound accepted a cue on every development start, so the abstention fallback was exercised in unit tests but **not** in this development population. Training cost remains the 3,009 binary profiling queries across 300 separate training groups from Step 15. B made **zero policy-side detector score calls** at decision time; the evaluator made 5,017 additional development candidate score calculations in a batch to construct the offline binary oracle. B used 2,624 per-start binary queries at budget five in total, including 555 initial verdicts. These evaluator calculations and training probes are not hidden inside the per-start five-query cap.

## Feasibility decision and evidence table

The development checks were fixed in the versioned config before this run. Group count 451 ≥ 200, B cue coverage 555/555 ≥ 50%, and B−M interval half-width 0.277 points ≤ 8 points pass. **Reachable headroom fails:** the unchanged candidate set can flip only 83 starts, while V already flips 77 at five queries, leaving `(83−77)/555 = 1.08108` points against the required five. Therefore the conjunction fails and the reserved Phish360 held-out attack evaluation remains sealed. No threshold, grammar, endpoint or result was changed to seek a pass.

| Claim layer | Evidence | Permitted conclusion |
| --- | --- | --- |
| Historical CompPhish abstract vectors | Frozen reported M−S and later M−R manuscript results; original paired and bootstrap records absent from this repository | Conditional reported vector priority effects; second study's 75/72 groups and logistic interval miss adequacy targets; no independent replay here |
| Step 15 Phish360 source-edit development | Hash-pinned aggregate, saved private traces and [saved-evidence audit](audit-2026-12-18-saved-evidence.md) | V=77, M=76, reachable=83/555; headroom gate failed; no held-out attack result |
| Step 17 representation development | [Representation diagnostic](step-17-phish360-representation-bridge.md) on the same candidates | Edited URL characters dominate the richer model's flips under this grammar; does not identify the cause of old vector effects |
| Step 18 new bounded-cue development | New config, code, public aggregate, private B trace and independent checker | B=77/555, M=76/555, V=77/555 at five; no protective advantage shown; no-go gate |
| Genuinely new held-out evaluation | **None** | No confirmatory, cross-dataset, functional-page, or deployment claim |

## Independent cohort intake: candidate, not a test

[PhreshPhish's dataset card](https://huggingface.co/datasets/phreshphish/phreshphish) identifies a CC BY 4.0 research dataset with labeled URL/HTML pairs, per-row collection dates, and separate train/test splits. Those fields make it a plausible **future intake candidate**. The card reports a very large archive, and its paper describes leakage-sensitive benchmarking; no PhreshPhish rows, source HTML or test outcomes were downloaded, opened, scored or used in Step 18. We have not checked actual file revision/hashes, collection-source labels, class-source shortcuts, domain/template/campaign overlap with CompPhish or Phish360, ability to obtain enough eligible connected groups, or whether the fixed grammar leaves adequate headroom. The dataset is therefore **not yet qualified** as an independent replication cohort. A source- and date-aware intake using permitted local metadata would be required before any prospective test freeze. A smaller [Zenodo URL-feature/screenshot dataset](https://zenodo.org/records/21379702) lacks archived HTML in its description and is not a direct substitute for this source-edit question. LNU-Phish's author site advertises URL/HTML archives, but its full source availability and use terms were unresolved in earlier intake; it was not used here. [PhreshPhish paper](https://arxiv.org/abs/2507.10854) and dataset card supply only preliminary public metadata for this decision.

## Reproduce and verify

Run from this repository root with the private, hash-pinned local inputs. `--registry` identifies the single existing feature-registry file above. No command accepts a held-out outcome path. Output must be a **new ignored** `.runs` directory:

```sh
PYTHONPATH=src .venv/bin/python -m compphish_impl.phish360_bounded_cue \
  --config configs/phish360_bounded_cue_development_v1.json \
  --step15-config configs/phish360_dev_attacks_v1.json \
  --step14-aggregate data/manifests/step14_phish360_detector_training_aggregate.json \
  --step15-aggregate data/manifests/step15_phish360_dev_attacks_aggregate.json \
  --step15-traces .runs/step15-phish360-dev-attacks-clean/private_attack_traces.jsonl \
  --registry '/absolute/path/to/hash-pinned/compphish_v4_feature_registry.json' \
  --feature-cache .runs/step14-phish360-detectors-clean/private_train_dev_features.jsonl \
  --development-scores .runs/step14-phish360-detectors-clean/private_development_scores.jsonl \
  --model-dir .runs/step14-phish360-detectors-clean/models \
  --phish .runs/step10-phish360/Phish360_phish.parquet \
  --output-dir .runs/step18-bounded-cue-dev-replay
PYTHONPATH=src python3 -m audit.verify_bounded_cue \
  --config configs/phish360_bounded_cue_development_v1.json \
  --aggregate data/manifests/step18_phish360_bounded_cue_development_aggregate.json \
  --b-traces .runs/step18-bounded-cue-dev-v1/private_B_traces.jsonl \
  --step15-traces .runs/step15-phish360-dev-attacks-clean/private_attack_traces.jsonl \
  --membership .runs/step13-phish360-regroup-v2/private_membership.jsonl
PYTHONPATH=src python3 -m unittest tests.test_phish360_bounded_cue \
  tests.test_attacker_interface tests.test_attack_development \
  tests.test_feature_edit_audit tests.test_phish360_dev_attacks -v
```

SHA-256: Step 18 config `90d0f0bede29247827d2d7e54b10ad6501b6846844a500debffe80d9a01151c4`; Step 14 aggregate `42274920474a203b87f1009b6ee2f4ae85531054e1193d474a9d98cde08421d2`; Step 15 aggregate `bcde03fe441d5124f7eaeb2876d57c1978a1868731270ab428e129f83b6e981b`; Step 15 trace `ab0c1b53bf94c9a0e3e3389782ff73cf49f8a9e1ef76e513f74bc71dc43141c7`; Step 18 aggregate `0125207ddbea67c4ce4c2e5f83b8bb1c2377b0b25cb82361cb8dc56717f2a383`; Step 18 private trace `21eddce9f6895fafc5bb9c01743a659d5bb63249c9b7b5d85f33f9a74a0a443b`. The run manifest contains the remaining input/model/raw-file hashes and the exact environment. Private URLs, HTML, models, membership, features and row-level traces must remain uncommitted.

**Paper implication:** Step 18 supplies a clearly bounded exploratory development result for a possible future methods section. It does not repair the old vector evidence gap, the failed Step 15 headroom gate, source realizability, or independent validation. The manuscript was not changed. A confirmatory run is **no-go** until a distinct permitted cohort passes intake and prospective feasibility, and a separate protocol is frozen by hash before any unexposed test outcome is opened.
