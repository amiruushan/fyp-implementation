# Step 4: source features and edit feasibility

Status: completed offline audit on 14 December 2026. The [aggregate](../data/manifests/step04_feature_edit_audit_aggregate.json) contains counts and input hashes only. No URL, HTML, row identifier, edited artifact, detector score, or attack outcome is committed. No live URL was visited or archived HTML executed.

## Method and reproducibility

`audit-features` checks the publisher release hashes, the frozen PoC feature registry, and the complete source-derived matrix hash before analysis. A new implementation independently reads all 15,358 URL/HTML pairs and recomputes the twelve registered URL and HTML features with pinned `beautifulsoup4==4.13.4`, `openpyxl==3.1.5`, and `tldextract==5.2.0`. It compares every recomputed value with the frozen PoC matrix and with the dataset's released feature table at an absolute tolerance of `1e-9` for numeric values. It preserves the PoC's narrowly defined recovery of malformed numeric HTML references.

The edit probe draws 100 legitimate and 100 phishing rows from distinct connected groups in the **original development split**, selected by a fixed hash seed. Each proposal starts from the archived source. Four typed edits are attempted: append a URL path segment, append a nonempty query key, append an image element with a local one-pixel data URI, or replace a missing/generic title. The edited URL/HTML is parsed again and **all twelve features** are recomputed. An edit is counted as reaching its intended feature only if that feature actually changes. All other changed features are counted as collateral effects. The local artifacts are parsed as inert data and discarded; no detector is consulted.

Run from a clean checkout with the licensed files and frozen PoC matrix available locally:

```sh
.venv/bin/compphish-fyp audit-features \
  --config configs/feature_edit_audit_v1.json \
  --raw-dir /path/to/compphish_v4 \
  --poc-manifest-dir /path/to/fyp-poc/data/manifests \
  --poc-matrix /path/to/fyp-poc/data/processed/compphish_v4_feature_matrix.csv \
  --output-dir .runs/step04-audit
```

The output directory must be empty. Its ignored run manifest records the exact code revision, environment, input hashes, and aggregate hash. The public aggregate omits local paths and row values.

## Results

| Check | Result |
| --- | ---: |
| Source rows; registered feature cells recomputed | 15,358; 184,296 |
| Mismatches against the frozen source-derived matrix | 0 |
| Malformed HTML document recovered; references delimited | 1; 11 |
| Development edit rows; distinct connected groups | 200; 200 |
| Appended image: eligible and intended image-count changes | 200; 200 |
| Appended URL path: eligible and intended path-slash changes | 200; 200 |
| Appended URL query: eligible and intended query-key changes | 200; 200 |
| Generic/missing title: eligible and intended title-flag changes | 8; 8 |

The released feature table disagrees with the recomputed archived source in **1,411 feature cells**: 659 image counts, 444 form counts, 159 inline-handler flags, 83 hostname digit ratios, and 66 missing-title flags. The other seven registered columns have zero differences at the declared tolerance. This is a source-versus-released-table finding, not a mismatch with the frozen PoC matrix. Continue to train on the source-derived matrix, never mix released and recomputed columns, and show these discrepancies in the final data-quality discussion.

Both URL edits changed URL length, numeric proportion, and entropy in all 200 sampled rows as well as their intended path or query feature. These are inseparable consequences of editing the URL string under this grammar. The appended image and title replacement changed only their intended registered feature in the eligible sample. The title edit applied to 8/200 sampled rows; its narrow coverage should be carried into future cue eligibility calculations. The [aggregate](../data/manifests/step04_feature_edit_audit_aggregate.json) gives per-edit change counts and the released-column mismatch breakdown.

## Decision and limits

The first four edit types are **source-expressible** and their registered feature effects can be checked by re-extraction. The resulting URL may point to a nonexistent route or query behavior; the data-URI image may not match the page's intended appearance; BeautifulSoup accepting serialized HTML is not strict HTML conformance. No edited artifact was rendered, served, or tested as a functioning page. This step therefore does not establish deployable phishing-page evasion or an attack success rate.

Do not treat the other eight features as independently editable coordinates. URL length, digit proportion, and entropy were observed only as collateral changes; embedded-URL edits need a separate URL-semantics review. Changing hostname digits or HTTPS requires control over a domain/TLS endpoint. Form counts require functional review, and inline event handlers involve active code. Their inclusion in a later source-edit grammar needs a separately documented justification.

Step 5 can train reference and stronger source-derived detectors on a declared development design. The later attack harness must preserve full feature recomputation and the limited edit grammar, count every binary query, and report coverage. The available archive is still the same source-confounded dataset used by the PoC; Step 4 supplies no independent confirmatory cohort. The institutional Class 1 declaration and its scope for this extension remain to be verified from the actual record before any publication claim.
