# Step 1: research contract and input inventory

Date: 14 December 2026. Status: completed desk and local-file audit; new experiment protocol remains to be frozen before any new final evaluation.

## Question and endpoint

The implemented PoC asked whether a truthful cue selected by local detector relevance gives a bounded attacker more early-search success than a truthful same-family fact selected without that relevance. Its outcome was a frozen model's binary prediction flip after direct edits to a feature vector. The attacker had the vector and a binary query interface; a disclosed cue changed coordinate priority. This design estimates a conditional, finite-budget priority effect. It does not demonstrate that an edited vector is a valid URL or functional phishing page, that the attacker learned hidden model parameters, or that a human user benefits from a cue.

The new implementation should preserve this estimand for direct reproduction and then address the main unresolved construct and robustness questions: whether controlled offline artifact edits yield the intended re-extracted feature changes, whether the effect survives a second prespecified search order and fairer cue comparators, and whether a new independent grouped cohort can support a more precise confirmation. These extensions are proposals until a versioned protocol defines exact arms, data, budgets, and analysis. A new same-archive rerun is exploratory unless its exposure and dependence are assessed honestly; it is not an independent replication.

## Evidence hierarchy

1. The two supplied PDFs define the proposed study and the current manuscript claims. Their SHA-256 digests are `5b86bb8cae936ceaf731d141e2f463b4555d4cd031e58a5b910ce9131cb71a22` (concept note) and `89917ba3846691432e64e38e85614c30131f1865efafda6f970d3b4aca05c7ee` (paper).
2. The owning PoC repository is [`amiruushan/fyp-poc`](https://github.com/amiruushan/fyp-poc). The paper's newer evaluation points to commit [`0a02272b`](https://github.com/amiruushan/fyp-poc/commit/0a02272b5c9b00a5ca8c1666af9f0c8ba5febb70). The available local checkout is clean at `cb196581f9b6732bd447b703eb50a665aa7ead62`, a descendant of that commit; its tracked-file diff from the paper commit is empty. For exact paper-linked reproduction, use the paper commit and its freeze manifest, not an unspecified branch tip.
3. Original-study authority: `configs/experiment_protocol_v3.json`, `data/manifests/compphish_v4_final_freeze.json`, `data/manifests/compphish_v4_final_results.json`, and the locally retained, ignored `data/processed/step11_final_selected_log.csv`.
4. Newer-study authority: `configs/random_cue_evaluation_frozen_v2.json`, `data/manifests/compphish_v4_random_cue_freeze.json`, and `data/manifests/compphish_v4_random_cue_final_results.json`. The newer evaluator writes an aggregate, not a retained row-level log, so its published grouped interval cannot be independently regenerated from the aggregate alone.
5. The concept note is a proposal. The PoC did not test a functional page edit, K0/K2 knowledge interaction, human comprehension, or the conditional minimax policy. Do not promote those proposals into completed claims.

The [claim ledger](step-01-claim-ledger.md) records exact populations and denominators. The [roadmap](../ROADMAP.md) describes the subsequent stages.

## Available inputs and integrity checks

The local paper-linked PoC checkout contains the seven analysis files listed in its CompPhish v4 release manifest. All seven match the recorded sizes and SHA-256 hashes, including the 725,995,327-byte `All_HTML.zip`. The manifest also inventories an optional `dataset Creator.zip`; that creator bundle is absent locally and was not used by the PoC pipeline. The source-derived feature matrix, both original model files, both newer model files, and all original and newer frozen artifacts checked against their freeze manifests. The original row-level selected-point log matches its result-manifest SHA-256. These checks establish file identity; they do not rerun extraction, training, or inference.

The dataset record identifies CompPhish v4, DOI `10.17632/fmbs4kp9wz.4`, CC BY 4.0, 15,358 URL/HTML pairs, and distinct phishing and legitimate acquisition sources. The PoC retained 15,355 rows after three exact URL/HTML/label duplicates. The original split has 10,318 connected domain/template groups. Its final partition has 2,303 rows (1,080 phishing, 1,223 benign). The newer frozen test contains 1,842 rows in 1,232 connected groups. These are dataset and manifest facts, not evidence of temporal or cross-source generalization.

The local host reports macOS 27.2.1 on arm64 and Python 3.14.5. The current PoC `.venv` is incomplete relative to the stage model requirements: it has NumPy 2.5.5 but no installed SciPy, scikit-learn, or joblib. The stage requirements pin NumPy 2.4.4, SciPy 1.17.1, scikit-learn 1.8.0, and joblib 1.5.3. Step 2 must create a fresh, locked environment before attempting reproduction. The present environment is not proof of the packages used when either frozen test ran.

## Data handling and ethics status

The local ignored `ethics_status_reported.json` says the researcher reported supervisor acceptance of Class 1 for the PoC and permission for local dataset processing on 22 November 2026. It explicitly says the declaration was **not independently inspected**. A form or draft in another FYP directory is not evidence of acceptance for this exact extension. The new offline artifact-edit and evaluation scope should be checked against the actual supervisor decision before data-dependent experiments. Do not commit the raw archive, HTML, row-level logs, model files, or ethics document to this public repository.

## Decision gates before new evaluation

- Confirm whether the supervisor's accepted declaration covers the proposed extension and local handling; record the decision privately.
- Identify an appropriate newly sourced archived cohort if a new confirmatory generalization claim is desired. The existing CompPhish v4 archive has already informed the PoC design and two frozen evaluations. If only it is available, label further work as development or exploratory and avoid an independent-replication claim.
- Freeze the exact primary population, distinct versus unrestricted random control, seeds or repeated-seed analysis, alternative search, query and feature budgets, artifact edit rules, group unit, precision requirement, interval method, and multiplicity treatment before opening a new final cohort.
- Keep abstract-vector flips separate from source-realizable feature changes. Any claim about functioning pages would require a separately specified functionality check and evidence.
- Only attempt the minimax selector if the prespecified coverage, distinct-cue, per-family support, and risk-estimate precision gates pass. No human-warning quality claim follows from this offline study.

## Step 1 completion statement

The document and repository lineage, local source availability, freeze integrity, claims, and missing proof have been inventoried. No raw source content or new final outcomes were evaluated in this step. The next implementation step is environment and package setup on the implementation branch; new data-dependent evaluation remains gated by the decisions above.
