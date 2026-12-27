# CompPhish implementation and final-paper roadmap

Status: Steps 1–17 and the [saved-evidence audit](docs/audit-2026-12-18-saved-evidence.md) are on `main` at `03d3f192e0cf606ef79f6a940e773fb96f8d2be8`. [Step 18](docs/step-18-bounded-cue-development-results.md) is a new exploratory development extension on a review branch. It compares a train-calibrated bounded factual cue with Step 15's matched controls on the same Phish360 development starts. B flipped 77/555 at five queries, versus M's 76/555 and V's 77/555. Its reachable-headroom feasibility check remains failed at 1.08 against five points. [Step 17](docs/step-17-phish360-representation-bridge.md) remains a representation diagnostic, not a resolution of the older vector contrast. The reserved Phish360 pages stayed sealed until Step 27, which opened them once on 27 December 2026; they are now used up. An author-approved final paper remains pending.

**Research amendment:** Treat the original M-versus-first-available and later M-versus-random outcomes as frozen evidence about early-query priority in abstract vectors. The revised prospective question tests the additional query saving from a model-selected cue against a capable binary-only attacker on source-derived, dependency-checked edits, with all-start policy coverage. The redesign document defines the new comparison, development gates, and manuscript integrity checks. It does not claim a new experimental result or alter an exposed final set.

## Research objective and current evidence

The research question is whether revealing the identity of one truthful, locally model-relevant phishing-detection cue changes a bounded attacker's success compared with revealing a truthful cue selected independently of model relevance from the same feature family. The measured PoC endpoint is a binary prediction flip after direct changes to the detector's feature vector. It is not a validated edit to a URL or functioning webpage, and it does not measure how well a person understands a warning.

The concept note proposes an offline CompPhish v4 experiment with source-verified features, group-separated data, factual cue checks, paired V/S/M comparisons, and a conditional uncertainty-calibrated minimax selector. The completed paper reports two narrower frozen evaluations. In the original test, model-selected minus first-available same-family cue bypass was +53.20 percentage points for logistic regression (344 rows, 268 groups) and +13.71 for boosting (299 rows, 237 groups), at one changed coordinate and five total binary queries. In the later same-dataset holdout, model-selected minus seeded random distinct same-family cue was +41.92 points (198 rows, 75 groups) and +6.88 points (218 rows, 72 groups). The later test missed the planned 200 matched-group gate for both models. All cue-order success rates converged by 20 queries in that test. These results support a conditional early-search priority effect, with limited coverage and uncertain effect magnitude.

The PoC repository is `amiruushan/fyp-poc`; the paper identifies commit `0a02272b5c9b00a5ca8c1666af9f0c8ba5febb70` for the newer evaluation. This implementation repository's current stage is described in the status paragraph above. Its saved-evidence audit could not independently replay the older vector intervals because the original paired rows and bootstrap inputs are absent here. A hash-pinned local feature registry is reused by later implementation stages, but this does not make the older PoC outcomes part of this repository's evidence.

The source of truth for each reported result is its specific frozen protocol, freeze manifest, and aggregate result, with original and newer studies kept separate. The concept note is a proposal, not a specification that all its hypotheses were implemented. The paper is a draft, not evidence of results beyond the recorded artifacts.

## Intended implementation

Build a reproducible, offline research implementation around the archived dataset: data and provenance checks; source-derived feature extraction; frozen detectors; factual cue selection; a binary-query attack harness with matched controls; artifact-level feasibility checks where deterministic edits can be justified; grouped statistical analysis; and a read-only results viewer if useful for the FYP presentation. Keep any original PoC reproduction separate from new exploratory or confirmatory work. Do not add live phishing-page visits, deployment, credential collection, or active scanning.

An improved final paper requires a stronger measurement, not just a larger application. The highest-value extensions are (a) testing whether selected features can actually be changed in archived artifacts and re-extracted as intended, (b) testing comparator and attack-order robustness, and (c) obtaining enough genuinely new independent groups for a precise confirmatory comparison if an appropriate dataset is available. A minimax disclosure selector is optional and should only be evaluated when factual-cue coverage and risk-estimate precision support it. It cannot be called a safe or user-beneficial warning policy without separate evidence.

## Sequential steps and exit criteria

### 1. Freeze the research contract and inventory inputs

- Record exact PoC commit, paper version, concept note, dataset version, licenses, raw-file hashes, local computing environment, and institutional ethics scope. Inspect the full PoC tree and versioned manifests before reusing code.
- Create a claim-to-artifact ledger: original M-versus-first-available results, newer M-versus-random results, denominators, limits, and what cannot be reproduced from public aggregates because raw files and row-level logs are absent.
- Define the new research question and whether the next phase is exploratory or a new confirmatory study. Do not rename a same-archive reuse as independent replication.
- **Exit:** signed-off protocol outline, provenance inventory, data-access/ethics status, and explicit list of available and missing artifacts. Stop the next data-dependent stage if required source files or authorization are missing.

### 2. Set up the implementation repository and reproducible runtime

- Create a small Python package with command-line stages, versioned configuration, a dependency lock, structured logs, machine-readable manifests, and separate `raw`, `intermediate`, and `results` locations. Ignore raw pages, model binaries where licensing requires, and row-level attack logs.
- Add deterministic seeds and checks for hashes, row counts, group isolation, and configuration compatibility. Preserve PoC artifacts unchanged; import or adapt only audited components with their origin recorded.
- **Exit:** a clean checkout can install dependencies and run a smoke pipeline on synthetic inert records. A run manifest records code revision, dataset hashes, environment, and command arguments.

### 3. Audit and prepare data without leakage

- Obtain CompPhish v4 under publisher terms and verify the 15,358-pair release, URL-to-HTML mapping, labels, exact duplicates, mixed-label HTML groups, and source metadata. Reconstruct or verify connected domain/template groups before splitting.
- Determine whether a separate permitted archived cohort exists for new confirmation. Any records or groups whose attack outcomes informed the PoC must be marked exposed. If no genuinely new cohort is available, keep later tests exploratory and state the same-dataset limit.
- Audit class-source shortcuts and feature distributions; document unavailable timestamps rather than claiming a temporal holdout.
- **Exit:** immutable data manifest and group-atomic partitions with automated overlap checks. Report raw, excluded, retained, and group counts.

### 4. Rebuild detector inputs and audit source-edit feasibility

- Implement the twelve pinned URL/HTML feature definitions from archived source, including parser versions, public-suffix settings, missing-value behavior, feature order, and family membership. Compare with the published feature table and explain discrepancies. Retain source-derived values consistently.
- Check representative difficult cases independently, then audit the full evaluation partition before any final run. Explicitly encode dependencies among features; classify each coordinate as artifact-editable, conditionally editable, or abstract-only. Apply representative inert URL/HTML edits and re-extract every registered feature, logging collateral changes and syntactic validity.
- **Exit:** reproducible feature matrix, independent mismatch audit, and a feature/edit feasibility report. Decide whether the source-derived endpoint is viable. Any unexplained difference in a primary feature blocks a frozen evaluation.

### 5. Establish detector baselines and operating points

- Reproduce the two PoC detector families on the declared train/development design, including train-only preprocessing, fixed hyperparameter grid, and threshold selection from development data. Preserve original thresholds for exact PoC replay; choose new thresholds only under a new versioned protocol.
- Develop at least one stronger source-derived detector or representation, with predeclared development performance and coverage gates. Audit class-source shortcuts, calibration, and edit robustness. Do not infer realism from feature count alone.
- Report FPR with denominator and interval, recall, precision, ROC-AUC, and PR-AUC; inspect source-shortcut sensitivity. Keep fitting, threshold selection, and attack planning away from the final groups.
- **Exit:** hashed model artifacts and an auditable baseline report. Original-result reproduction is labeled as reproduction; any new fitted model receives a distinct version.

### 6. Implement factual cues and matched attacker interfaces

- Generate concise cues from source-verified feature values. Audit factual correctness, model relevance under the declared local diagnostic, eligibility, distinctness, and abstention. Do not describe a local score reduction as SHAP or as a causal webpage explanation.
- Implement verdict-only, first-available, seeded-random, model-selected, and factual global-rank cue arms with identical starting examples and source-edit grammar. Specify a capable binary-only comparator interface; fit and validate its prior in Step 7 before attack evaluation. Define an all-start fallback/abstention policy and its matched comparator. Report distinct and unrestricted random policies separately. The four-feature source grammar does not support a meaningful same-family primary contrast; retain the original PoC comparison as a separate reference.
- Define any K0/K1/K2 arms so semantic knowledge can actually affect attacker decisions. If the same algorithm ignores that knowledge, collapse the cells and do not claim a knowledge interaction.
- **Exit:** paired-arm plan logs and checks showing that only the prespecified cue or priority changes across arms; cue coverage and failures are reported before attack outcomes are considered. No real attack outcome is evaluated in this step.

### 7. Build bounded attacks and source-edit checks

Status: completed on development groups in [Step 7 report](docs/step-07-offline-source-attacks.md). The source grammar was expanded to 9–10 independent edits per start; a train-group binary-only prior was fitted and compared with the Step 6 cue arms at fixed budgets. No method-validation or final attack outcome was opened. The original abstract PoC ordering is preserved as historical reference because its candidate values differ from the source-edit grammar; it is not numerically pooled with this run.

- Implement a binary-verdict query interface that counts the initial verdict and every submitted candidate. Log accepted/rejected proposals, query order, changed coordinates, magnitude, stop reason, CPU time, and seed. Keep evaluator-side score calls separate from attacker queries.
- Run the PoC ordering as a reference, then one prespecified alternative ordering for robustness. Use the same candidate values and budgets across disclosure arms; audit that any no-cue replay matches its frozen reference when inputs and model are identical.
- Apply only deterministic inert offline edits to archived artifacts where the Step 4 grammar establishes feasibility. Re-extract all registered features and record desired changes, collateral changes, syntactic validity, and local rendering where meaningful. A source re-extraction success does not establish a functional or deployable page.
- **Exit:** complete query and edit trace; invariant checks pass; the report separately states abstract-vector flips, source-realizable changes, and any untested functionality.

### 8. Pilot, freeze, then evaluate once if the gates pass

Status: the [Step 8 development pilot](docs/step-08-pilot-and-freeze-decision.md) is complete. All three detectors fail the five-point reachable-headroom gate, and no newly sourced independent cohort or row-level source provenance is available. The confirmation freeze is deferred; method-validation and final outcomes remain unopened. One hundred development random-cue seeds were evaluated as sensitivity, not as new independent samples.

An [independent-cohort feasibility follow-up](docs/step-08b-independent-cohort-feasibility.md) audited a public LNU-Phish snippet and compared three other author-documented sources. It found a class-linked missing-URL-scheme pattern in the snippet and no currently ready cohort under these gates. This is an intake audit, not a new attack result.

- Use development data to measure cue coverage, independent group counts, reachable attack headroom, budget saturation, expected interval width, and feasibility of source-derived changes. Fix an all-start primary contrast against the prespecified binary-only comparator, population, full query-budget curve, primary budget, failure cost, seeds or seed aggregation, clustering unit, equivalence margin, multiplicity rule, and planned sensitivity tests before opening a new final set. Treat repeated random seeds on exposed test rows as post hoc sensitivity, not additional independent samples.
- Freeze code, models, data membership, protocol, and analysis by hash. Validate on a separate method-check partition. Run a new final evaluation once only when data-access, group-count, precision, and artifact-integrity gates pass. If they fail, report the pilot and narrow the claim; do not tune on or repeatedly reopen a final set.
- Fit a minimax cue selector only if two-or-more eligible-cue coverage, per-family support, cross-fitted risk precision, and a frozen evidence-quality floor all pass. Treat this as a secondary empirical policy with no human-utility or privacy guarantee.
- **Exit:** write-once final result, full denominators and paired discordance counts, group-aware intervals, complete budget curves, and signed freeze verification.

### 9. Audit results and revise the IEEE Access paper

Status: a revised working TeX manuscript and [audit](paper/STEP09_AUDIT.md) were merged in PR #11. The current source began from the older PoC TeX at the researcher's direction and is not a paragraph-for-paragraph reconstruction of the supplied 17-page PDF. A TeX engine was unavailable for a new build; author declarations, references, and final PDF inspection remain open.

- Independently recompute headline arithmetic and grouped analysis from row-level records; compare the manuscript against result manifests. Show absolute rates, paired differences, uncertainty, cue coverage, detector context, and feasibility outcomes by separate study and denominator.
- Update abstract, method, results, figures, related-work comparison, limitations, reproducibility instructions, ethics and data availability. Verify all author, funding, conflict, ethics, AI-assistance, citation, DOI, archive, and template statements against the current manuscript and primary records. Distinguish original PoC, new exploratory analyses, and any newly frozen confirmation. Keep unsupported website, user-benefit, privacy, and generalization claims out of conclusions.
- Build and visually review the final PDF in the required IEEE Access format and provide a reproducibility package with pinned code and permissible aggregate artifacts. Follow current IEEE Access author and reproducibility instructions at submission time.
- **Exit:** final manuscript and code package whose tables, figures, claims, source citations, and artifact hashes have all been checked against the final records.

### 10. Obtain and vet an independent cohort

Status: the [Step 10 intake decision](docs/step-10-independent-cohort-intake.md) selected the publicly downloadable Phish360 class Parquet files as a no-email route for **narrower external validation**. Both files were hash-pinned and audited for schema, URL schemes, duplicates, and CompPhish overlap without model scoring. They lack row-level collection dates and feed-source identifiers, so they cannot support the original broad temporal/source-independent confirmation claim. LNU-Phish author contact is optional and not required. PhiShark's published conditions prohibit evasion use absent a project-specific written exception. No new training or held-out attack scoring was authorized by this intake audit.

- Use the author-linked public Phish360 files and pin their hashes; do not redistribute raw records. The audit already established URL/HTML presence and preliminary overlap. Mark absent per-row dates/feed sources as a claim limitation.
- Build connected groups and exclude CompPhish-overlap groups before a fixed train/development/held-out membership; Step 11 records this prospective split.
- Audit other class shortcuts and source-edit feasibility on development-only data, then predeclare detector and attack protocols and apply development feasibility gates. Do not open held-out attack outcomes until the full protocol is frozen.
- **Exit:** an author-sourced, hash-pinned URL/HTML cohort with enough independent groups and a defensible, explicitly narrower claim, or a documented decision to finalize the work as exploratory only.

### 11. Fix Phish360 connected groups and cohort membership

Status: the [Step 11 report](docs/step-11-phish360-grouped-cohort.md) and aggregate record show 10,748 source rows, 802 excluded after connected CompPhish-overlap expansion, and 9,946 retained in group-atomic training/development/held-out partitions. No detector or attack outcome was computed. The split is a data-membership record, not authorization for a confirmatory run.

- Keep raw records and row membership private; commit hashes and aggregate counts only.
- Next audit near duplicates, class shortcuts, and source-edit feasibility using training/development only. Then fit and gate detectors, with held-out attack outcomes still sealed.
- **Exit:** reproducible group-exclusion and cohort membership with no cross-partition connected group, explicit denominators, and a declared within-archive claim limit.

### 12. Audit Phish360 development quality and edit feasibility

Status: the [Step 12 development pilot](docs/step-12-phish360-development-pilot.md) found 92 high-similarity train/development pairs across 52 distinct Step 11 group pairs, including 70 pairs with identical normalized visible text. The Step 11 split is therefore a no-go for detector training until content-based grouping is revised. The 200-row source-edit pilot confirmed path, query, and image feature changes; a generic-title edit was eligible once. `folder_name` metadata directly encodes the class and must be excluded from all model inputs. No held-out attack outcome was opened.

- Inspect flagged pairs privately and predeclare a conservative content-link or exclusion rule. Build a versioned replacement group split before fitting models.
- Repeat the development-only quality screen on that replacement split; then assess detector and source-edit attack feasibility under an explicit source-derived feature whitelist.
- **Exit:** aggregate quality and edit evidence with an honest go/no-go decision, preserving the original Step 11 membership as history.

### 13. Replace Phish360 groups using visible-text links

Status: the [Step 13 report](docs/step-13-phish360-content-regroup.md) records a versioned data-only regrouping of all 10,748 rows. The new split excludes 817 rows and retains 9,931 across 8,257 training/development/held-out groups. A repeat development screen found zero high-similarity cross-partition pairs under the declared heuristic. No detector, attack, or held-out outcome was computed.

- Preserve the Step 11 membership and the Step 12 pilot as historical records; use the v2 membership for subsequent Phish360 development work.
- Keep the short-text, truncated-text, metadata shortcut, and absent row-source/date limits explicit.
- **Exit:** hash-pinned replacement membership with no old group split or new group crossing partitions, and a development-only screen that no longer flags the Step 12 content-link failure.

### 14. Train and gate Phish360 source-derived detectors

Status: the [Step 14 report](docs/step-14-phish360-detector-training.md) records three models fitted on 6,014 training rows and selected on 1,859 development rows. At 23/1,177 development false positives, boosting detects 376/682 phishing rows and a URL-character plus numeric model detects 555/682. The stronger-model development point gate passes; this is not a held-out result. No collection metadata enters model inputs and no held-out row is feature-extracted or scored.

- Carry the serialized local model hashes and private score/feature-cache hashes into the next development-only attack pilot.
- Assess all-start cue coverage, capable trained binary-only comparator headroom, edit semantics, grouped uncertainty, and budget saturation before deciding whether a later held-out freeze is justified.
- **Exit:** hash-pinned detector models, development operating points and strata, and a source-bias limitation report with no held-out outcome opened.

### 15. Pilot source-edit attacks and decide whether to freeze

Status: the [Step 15 report](docs/step-15-phish360-development-attacks.md) records matched train-profiled, development-only source edits for three Step 14 detectors. On the primary URL-character model, the model-selected cue has no positive five-query effect over a trained binary-only attacker (76/555 versus 77/555), and reachable headroom is 1.08 points against the predeclared 5-point minimum. The primary gate fails. No held-out attack outcome was opened.

- Preserve the failed pilot and its frozen configuration, aggregate, paired arithmetic, and private trace hash without retuning the observed development set.
- Keep held-out attack outcomes sealed under this protocol. Reframe the manuscript around the abstract-to-source gap, or design a genuinely new question and an unexposed evaluation plan before any later confirmation.
- **Exit:** a reviewed no-go decision, reproducible aggregate, and accurate research-claim boundary.

### 16. Align the working paper with the Phish360 no-go

Status: the [Step 16 audit](paper/STEP16_AUDIT.md) checks the new manuscript claims against Steps 13–15. The working [TeX](paper/manuscript.tex) now separates two frozen abstract-vector studies from the CompPhish and Phish360 development source-edit pilots. It states the primary Phish360 V/M result, the failed headroom gate, and the sealed held-out status. No current PDF could be compiled without a TeX engine; author declarations and the final submission package remain open.

- Preserve the negative result and avoid a positive source-edit or deployed-warning claim. Verify all new table arithmetic from committed aggregates.
- Obtain author approval of declarations and interpretation, verify remaining bibliography, build and inspect the PDF, and make a permanent reproducibility release before a submission-ready claim.
- **Exit:** an evidence-aligned editable manuscript and claim audit, with remaining author and typesetting work explicit.

### 17. Diagnose representation effects on the same Phish360 development starts

Status: the [Step 17 report](docs/step-17-phish360-representation-bridge.md) compares target-only numeric, fully re-extracted numeric, and full-source model inputs for the same Step 15 candidates, starts, cue policies, source-trained binary prior, and query budgets. For the URL-character detector, full-source scoring produces 177 candidate flips against 13 with re-extracted numeric features and unchanged URL text; 164 added flips arise when edited URL characters are used. The full-source query paths replay Step 15 exactly. This is exploratory and does not isolate the original PoC's abstract-versus-source difference or reverse the Step 15 no-go.

- Preserve the Step 15 source result and its failed headroom gate. Report candidate-level and attacker-level ablations with their separate denominators.
- Keep the reserved held-out attack partition sealed. Use the bridge to refine the working paper's mechanism discussion, then finish author verification and PDF production.
- **Exit:** a hash-pinned development-only mechanism report, exact source replay, and explicit limits on the causal interpretation.

### 19. Rerun the two CompPhish vector studies in this repository

Status: run once under a [protocol](docs/step-19-compphish-vector-studies-protocol.md) committed beforehand; see the [results](docs/step-19-compphish-vector-studies-results.md). M-S is +46.13 (logistic) and +9.57 (boosting) points. M-R is +30.18 and +1.94 points; the boosting interval includes zero, and both M-R comparisons fail the 200-group check.

- Rebuild the matched M-S and M-R comparisons from the paper's description, with declared choices wherever the paper gives no exact rule.
- Treat the output as a rerun on partitions that were already opened. It is not a new confirmation.
- **Exit:** a verified aggregate whose numbers are reported whatever their size or direction.

### 20. Test explanations against a verdict-trained attacker, on feature vectors

Status: **complete, exploratory.** See the [protocol](docs/step-20-cue-aware-vector-protocol.md) and [results](docs/step-20-cue-aware-vector-results.md). The cue adds no material benefit to a verdict-trained attacker at five queries, but almost no room was left for one.

- Compare trained and untrained attackers with and without the cue, add FIGA, and compare explanation types.
- Treat every result as exploratory, because both partitions were already opened.
- **Exit:** a verified aggregate, reported whatever its size or direction.

### 21. Repeat the test on edited Phish360 source

Status: **stopped at the design stage.** See the [protocol](docs/step-21-phish360-cue-aware-source-protocol.md) and [results](docs/step-21-phish360-cue-aware-source-results.md). Two edit lists gave 0.0 points of room, so the development and held-out partitions were not used.

- Refit the detectors on three quarters of the training groups and let the attacker learn on the rest.
- Use the development partition once, and only if the learning pages show at least 10 points of room.
- **Exit:** one reported development result, or a reported stop at the design stage. The held-out partition stays closed.

### 22. Count every verdict an attacker uses

Status: **run once, main comparison not usable.** See the [protocol](docs/step-22-verdict-cost-protocol.md) and [results](docs/step-22-verdict-cost-results.md). The tuning rule treated the attackers unequally, and a random cue saved as much as the real one.

- Let the attacker learn while it attacks, and measure the share of verdicts that one cue saves.
- Use a hardened detector as the main one, and evaluate only if a perfect hint could save at least 20%.
- **Exit:** one reported exploratory result, or a reported stop at the design stage. Phish360 is not used.

### 23. Repeat the verdict-cost comparison with equal rules

Status: **stopped at the placebo check.** See the [protocol](docs/step-23-verdict-cost-followup-protocol.md) and [results](docs/step-23-verdict-cost-followup-results.md). Two sets of random cues differed by 6.25%, above the 5% limit, so no final page was evaluated.

- Give every attacker the same query limit, learning weight and number of pages, and compare real cues with random cues.
- **Exit:** one reported post hoc result, with no further correction.

### 24. Reanalyse saved results

Status: **done, post hoc.** See the [results](docs/step-24-saved-result-reanalysis.md).

- Count learning verdicts, report the precision of the two failed requirements, and give success at every query limit, without any new detector query.
- **Exit:** descriptive results only. Neither failed requirement is met by pooling.

## Step 25 - Largest loss from any first cue

Status: **done, exploratory.** One forced change could not cost T five points at five queries; forcing a whole feature is unclear for boosting source edits. See the [results](docs/step-25-first-cue-loss-results.md), the [protocol](docs/step-25-first-cue-loss-protocol.md) and the [prior-art check](docs/step-25-prior-art-check.md).

## Step 26 - Do truthful explanations undo detector rotation?

Status: **run once, exploratory.** For detectors with different features, yes: rotation took 31.55 points from a two-query attacker and a truthful cue gave 24.25 back; a cue computed from the whole pool gave nothing back. With shared features, rotation gave little protection. See the [results](docs/step-26-detector-rotation-results.md) the [protocol](docs/step-26-detector-rotation-protocol.md) and the [prior-art check](docs/step-26-prior-art-check.md).

## Step 27 - Confirming test of Step 26 on new pages

Status: **run once, prospective; all three main claims supported.** On reserved Phish360 pages, with one edited try, rotation took 19.81 points from the attacker, a truthful cue gave 12.98 back and a pool cue 0.47. With nine of 12 features each the answer is "unclear", and with two edited tries it is "no". The reserved pages are now used up. See the [results](docs/step-27-confirmatory-rotation-results.md), the [plan](docs/step-27-confirmatory-rotation-preregistration.md) and the [claims report for Steps 25 to 27](docs/novelty-claims-report.md).

## Operating rule for this project

Each step ends with a short evidence report: what changed, commands run, checks passed or failed, numbers and denominators, unresolved limitations, and the exact next decision. The researcher directs when to advance. No favorable outcome is assumed, and a failed feasibility gate changes the claim rather than the saved result.

## Source record

- Supplied concept note: `Updated_CompPhish_FYP_Research_Concept_Note_2026-11-21-2.pdf` (21 November 2026), 10 pages.
- Supplied manuscript: `Amiru Ushan.pdf`, 17 pages, “Truthful Cue Selection and Bounded Feature-Space Evasion of Phishing Detectors.”
- PoC repository: <https://github.com/amiruushan/fyp-poc>; original aggregate `data/manifests/compphish_v4_final_results.json`; newer frozen branch record at commit `0a02272b5c9b00a5ca8c1666af9f0c8ba5febb70` with `configs/random_cue_evaluation_frozen_v2.json` and `data/manifests/compphish_v4_random_cue_final_results.json`.
- Dataset publisher: <https://data.mendeley.com/datasets/fmbs4kp9wz/4>.
- IEEE Access preparation and reproducibility: <https://ieeeaccess.ieee.org/authors/preparing-your-article/> and <https://ieeeaccess.ieee.org/authors/reproducibility/>.
