# Step 10: independent-cohort access and intake decision

**Status (14 December 2026): no-email alternative found and audited; no-go for training or held-out attack evaluation pending a new protocol.** The researcher cannot pursue dataset-author email requests. The public Phish360 class Parquet files were downloaded into ignored local storage and audited without model scoring. LNU-Phish author contact is no longer part of the selected route. No detector was trained, and no method-validation or final attack outcome was opened in this step.

## Decision from current primary sources

| Candidate | Evidence relevant to this study | Intake decision |
| --- | --- | --- |
| [Phish360, author page](https://web.cs.hacettepe.edu.tr/~selman/phish360-dataset/) and [author-linked public Parquet folder](https://drive.google.com/drive/folders/1ulQYtb63pZlhgcKMuTeiDze1onsY1yKT) | The author's paper describes academic availability. Both public class files downloaded without an email or form. They contain 10,748 URL/HTML/label rows, with HTTP and HTTPS in both classes. The files have no per-row collection date or feed-source field. The [local aggregate](../data/manifests/step10_phish360_schema_overlap_aggregate.json) records exact hashes, schema, duplicates, and CompPhish overlap without raw rows. | **Chosen no-email route for a narrower external validation.** Before training, exclude cross-archive overlap groups, audit group/source shortcuts and source-edit feasibility, and freeze a within-archive claim. No temporal or source-independent claim is supportable from these Parquet fields. |
| [LNU-Phish, author page](https://lnu-phish.github.io/) | The authors publicly describe URL, raw HTML, source feed, capture information, and a 550 MB no-screenshots release explicitly useful for problem-space perturbations. The 99-record local snippet audit found a scheme/class shortcut (all 59 benign URLs lacked a scheme; all 40 phishing URLs included one), and the author page's total conflicts with the sum of its class counts. A formal dataset license and permission for this exact study were not located on that page. The public OneDrive archive link returned HTTP 403 to a header request and a 1 KB range request from this environment on 14 December 2026. The author-hosted checksum endpoint returned `CADE413FF41A1D7B5CA528336E3B9E8A579540219CCCD5963D001F67CE6B18A1`. | Optional alternative only; no author-contact action is expected from the researcher. |
| [PhiShark 2026, provider page](https://phishark2026dataset.com/) and [access conditions](https://phishark2026dataset.com/access-terms/) | The release advertises row source/timestamps and available raw page artifacts, but access requires manual academic approval and a signed data-use agreement. Its published terms say the data must not be used to facilitate evasion. The proposed source-edit attacks may fall under that prohibition even though they are inert and offline. | **Do not use for this attack protocol under the current terms.** A signed DUA or a written provider determination explicitly allowing this particular evaluation would be necessary before reconsideration. Do not represent an ordinary academic access approval as evasion permission. |
| [PhreshPhish v1.0.1, maintainer card](https://huggingface.co/datasets/phreshphish/phreshphish) and [maintainer clarification](https://huggingface.co/datasets/phreshphish/phreshphish/discussions/14) | URL/HTML pairs and scrape dates are available, but the maintainers do not release per-row source-feed attribution. The card limits use to anti-phishing research; the maintainer says the data cannot be used to make better phishing pages. The full HTML release is large, and a local 100-row train convenience sample is insufficient for confirmation. | **Backup for an explicitly defensive external study only after scope clarification.** It does not satisfy the current row-source provenance gate, and its test split must remain unopened. |
| [WikiPhish, author page](https://www.hornetsecurity.com/en/wikiphish/) | Potential URL/HTML/screenshot cohort, but access and row-level provenance/use rights are unverified in this project. | Backup lead, not a ready cohort. |

## Phish360 public-file audit (no email)

The [authors' paper](https://doi.org/10.3390/app16020751) says the dataset and codebase are available for academic use. The [author page](https://web.cs.hacettepe.edu.tr/~selman/phish360-dataset/) links a public [Google Drive Parquet folder](https://drive.google.com/drive/folders/1ulQYtb63pZlhgcKMuTeiDze1onsY1yKT); those two files downloaded anonymously on 14 December 2026. This is evidence of academic availability, not a separately verified open license for redistribution. The raw files remain under ignored `.runs/step10-phish360/` and are not committed. The committed [aggregate](../data/manifests/step10_phish360_schema_overlap_aggregate.json) contains no URL, HTML, or row identifier. Local SHA-256 values pin the exact audited downloads but are not publisher-signed checksums.

| Intake check | Legitimate | Phishing |
| --- | ---: | ---: |
| Rows / author count | 6,416 / 6,416 | 4,332 / 4,332 |
| Missing URL / HTML | 0 / 0 | 0 / 0 |
| HTTP / HTTPS URLs | 3,873 / 2,543 | 2,484 / 1,848 |
| Duplicate literal URLs within class | 38 | 76 |
| Duplicate exact HTML within class | 24 | 145 |
| Row-level date or feed-source column | absent | absent |

No exact URL or exact HTML value was shared **between** the two files. Against the complete local CompPhish source-derived matrix, Phish360 has **2 exact URL-overlap rows, 331 hostname-overlap rows, and 798 registrable-domain-overlap rows** among 10,748 total. The registrable domains were computed with the pinned `tldextract` package's bundled public-suffix snapshot. These are preliminary pairwise overlap counts, not a full campaign/template connected-group audit. Exclude entire connected overlap groups before any prospective split; do not simply delete the two exact URLs. The Phish360 files do not reproduce the LNU snippet's missing-scheme/class shortcut, but other acquisition and content shortcuts have not yet been ruled out.

The class files each contain one Parquet row group and 22 or 23 columns. `full_html` was read only as inert text for length and exact-duplicate hashing. No captured URL was requested, no HTML was rendered or executed, and no detector or attack outcome was computed. The author page describes collection across 2020–2023 while the paper discusses weekly phishing collection through 2024; without per-row dates in these files, no temporal claim should be made from them.

Reproduce the hash-pinned schema and cross-archive overlap audit with the optional `pyarrow==23.0.1` dependency and the existing research dependencies. On the pinned Python 3.14 environment, install the optional extra with `.venv/bin/python -m pip install -e '.[phish360-intake]'`, then run:

```sh
PYTHONPATH=src .venv/bin/python -m compphish_impl audit-phish360 \
  --config configs/phish360_intake_v1.json \
  --legit .runs/step10-phish360/Phish360_legit.parquet \
  --phish .runs/step10-phish360/Phish360_phish.parquet \
  --poc-matrix /path/to/fyp-poc/data/processed/compphish_v4_feature_matrix.csv \
  --output-dir .runs/step10-phish360-recheck
```

The new output directory must not exist. The command hashes all three inputs before reading rows and rejects a changed file or class count. One targeted synthetic test checks overlap arithmetic, aggregate-only output, and wrong-hash refusal. A second independent one-off script produced the same key row, scheme, duplicate, and overlap counts. The local audit does not certify dataset rights, label validity, generalization, or attack feasibility.

## Prospective Phish360 gates

1. **Use and provenance:** retain the author page, academic-use statement, public Google Drive file IDs, local file hashes, and citation. Keep the downloaded Parquet files private. Because the author has not supplied a separate open-data license or per-row capture metadata, do not redistribute raw records or make a temporal/source-independent claim.
2. **Connected groups and overlap:** build registrable-domain plus HTML-template connected groups across both Phish360 classes. Exclude every group touching CompPhish, including the 798 preliminary registrable-domain-overlap rows, and remove conflicting-label or near-duplicate cases under a declared rule. The two exact URL matches alone are an insufficient exclusion criterion.
3. **Frozen population and split:** make a group-atomic train/development/held-out split before fitting detectors or inspecting attack outcomes. Record all denominators, eligibility, source-missingness, and class/URL/HTML quality checks. Because the public files do not expose the original per-row date or source feed, use a within-archive external-validation estimand only.
4. **Development-only feasibility:** fit the baseline and stronger detectors, check class/source shortcuts and calibration, re-extract features from inert source edits, and compare a trained binary-only attacker with model-selected cues on all detected starts. Count the binary-only prior's training probes separately. Measure headroom, cue coverage, independent groups, and interval precision before a confirmatory freeze.
5. **Go/no-go and one held-out run:** freeze exact data membership, code, models, grammar, budget, seeds, and analysis only if the development gates pass. If they fail, report the pilot and keep the paper exploratory. Do not tune or reopen held-out outcomes to obtain a favorable result. Any claim about a functioning phishing page requires separate functionality tests.

The old LNU snippet audit remains a historical feasibility record, but no LNU email, full-archive preflight, or access request is part of the selected route.

**Next dependency:** a prospective Phish360 protocol with group/overlap exclusion, a development-only detector and edit-feasibility pilot, and a narrower claim that does not require row-level feed or collection-date metadata. The existing Step 7–8 CompPhish implementation remains a separate development-only exploratory result. This step does not authorize opening Phish360 held-out attack outcomes or change the Step 8 no-go for a broad source-independent claim.

If Phish360 fails the new development feasibility gates, the no-email fallback is to finalize the project and paper as an exploratory study of the gap between abstract-vector cue effects and source-edit results. That route needs no additional dataset, but it cannot present a fresh confirmatory cue-risk result. The final paper still requires verified declarations, citations, and a compiled, inspected PDF.
