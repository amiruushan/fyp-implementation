# Current-state research audit (20 December 2026)

**Status: PARTIAL.** This is an audit of available evidence, not a new experiment. The clean implementation checkout was branched as `research/reproducibility-independent-validation` from `main` commit `2c5ebd3737d68915f3a31682d9c684cd97cd5774`. That commit includes Step 18 and the earlier original-vector availability audit. The `v1.0.0` tag remains `fbe82288aa356793c98cdbd7b9c9ffeb699a9164`. No uncommitted work was present before branching. The current PDF supplied for this task has SHA-256 `2a2c85f97ef96b11fb113e1546f00efce9623d941dbfdaff6e3fc8626a1904d7`; it is a 20-page manuscript, not a research instruction source.

## Existing implementation and stage status

| Capability or study | Owning records | Status and claim boundary |
| --- | --- | --- |
| CompPhish source audit, feature recomputation, detector baselines, cue grammar, inert source-edit development | Steps 03–08, `src/compphish_impl/`, `configs/`, `data/manifests/` | Implemented. Source recomputation and development arithmetic are documented, but the archive has class-source confounding, limited timestamps, and no functioning-page validation. Step 08 headroom gate failed. |
| Independent-cohort search and Phish360 intake/grouping | Steps 08b, 10–13 | Implemented development screening. Earlier Phish360 membership was revised after content overlap was detected; Step 13 membership is the current grouped version. No source-independent test result follows from this. |
| Phish360 detector, source-edit attack and representation diagnostic | Steps 14, 15, 17; saved-evidence audit | Development-only. The saved Step 15 trace and grouped interval were replayed locally by `audit/verify_saved_phish360.py`. Primary V/M flips were 77/76 of 555, with only 83 reachable; 1.08-point headroom failed the five-point gate. Step 17 is an exploratory representation analysis, not a gate repair. The reserved attack holdout remains unopened. |
| Bounded factual-cue rule | Step 18 config, runner, aggregate, private trace, `audit/verify_bounded_cue.py` | Implemented and checked on outcome-exposed development starts. B and V each flipped 77/555 at five queries; its headroom gate failed. No independently tested protective advantage or validated safe policy. |
| Historical CompPhish vector M–S and M–R | PoC historical records, later manuscript and claim ledger | Both studies are frozen historical reports from the same archive. M–R has only 75/72 matched groups against 200 required; its logistic interval exceeds the eight-point half-width limit. The studies are not cross-dataset replication. |

## Recovery update and limits of prior audits

The 18 December [saved-evidence audit](../audit-2026-12-18-saved-evidence.md) searched the implementation repository and its `.runs`; the [follow-up availability audit](../audit-2026-12-18-original-vector-evidence-availability.md) checked several local exports and backups. Neither inspected the historical `fyp-poc` working tree, because that earlier task excluded it. The present task expressly authorizes **read-only** inspection there. Its local `data/processed/step11_final_selected_log.csv` exists, and SHA-256 `94acd51c6bd9241356a16ec04fa35e73f109f64e02868d0e23513c21d29feec8` matches the digest embedded in its original Step 11 result manifest. It has paired five-query columns and connected-group IDs. This is a meaningful change in available evidence, not a contradiction of what those implementation-only audits searched. The M–R evaluator appears to have written an aggregate but no analogous paired-row log. Full provenance and replay results are documented separately in this upgrade.

## Scientific claim and integrity assessment

- **Verified within the implementation's saved development observations:** Step 15 Phish360 paired counts, query accounting, grouped interval and failed headroom gate. The saved Step 18 B analysis is exploratory and requires its private trace for local replay.
- **Pending independent recovery check:** the original M–S five-query matched results and interval can potentially be replayed from the hash-bound PoC selected-row log. This does not verify its entire budget curve, candidate histories, model fitting, source fidelity, or functioning pages.
- **Aggregate only:** the M–R result manifest and split/config/freeze records exist in PoC, but original matched row outcomes have not been located. Its reported 75/72 group-count failures and logistic precision failure must be retained.
- **Unverified or unsupported:** original first-outcome access times, full vector query histories, cross-dataset generalization, page functionality, human recipient usefulness, and a safe disclosure policy. The manuscript's five-dimension assessment is conceptual, not independently validated.
- **Chronology risk:** Git commits and hash manifests can establish that an artifact existed at a commit, but cannot by themselves prove the actual first opening of a holdout. The previous saved-evidence audit also reports the first Step 15 development outcome predating the commit containing its attack config.
- **Publication risk:** private row logs contain identifiers and group IDs; archived URLs/HTML and model binaries have licensing and disclosure implications. Keep them local. No public supplement or release is authorized by this audit.

## Resource and archive checks

The code targets Python 3.14 on macOS arm64 and a pinned research lock; verification of saved CSVs and aggregate JSON is CPU-only and fits a 16 GB laptop. New model training and confirmation are outside this stage. The three specified Zenodo record pages and their DOI redirects were inaccessible through the available web and browser routes on 20 December 2026, so their **actual file inventories, checksums and licences remain unverified**. Their identifiers are citations in the manuscript, not evidence that the files contain missing rows. The Mendeley search index shows CompPhish v5 as the current version and lists v4 as an earlier version; the original study used v4, and v5 must not be substituted for it.

## Recommended work and hard stops

1. Bind the recovered Step 11 log, original split, protocol, frozen hash manifest and result manifest by digest; replay only saved five-query observations with an independent read-only checker and meaningful tamper tests.
2. Inventory all original PoC artifacts by provenance class. State explicitly which M–R row records and first-access records are missing. Do not regenerate final outcomes to fill the gap.
3. Keep the Phish360 development no-go and all historical inadequacy decisions. Write a new prospective confirmation protocol and dataset suitability assessment without opening any reserved outcome.
4. Package code, aggregate-only verification outputs, claim boundaries and reproduction instructions for review. Publication, training and any confirmatory run require separate approval and applicable ethics/rights clearance.

**Currently blocked:** full M–R paired/group bootstrap replay; proof of original first-access chronology; independent dataset confirmation; any claim about functional website evasion or recipient benefit. Documentation and a saved-observation Step 11 replay can improve reproducibility but cannot create independent confirmation.
