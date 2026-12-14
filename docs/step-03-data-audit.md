# Step 3: CompPhish v4 source and group audit

Status: completed offline source audit, 14 December 2026. The [aggregate result](../data/manifests/step03_data_audit_aggregate.json) contains counts and hashes only. Archived HTML, URLs, row identifiers, split membership, and the machine-specific run manifest were not copied into this repository. No model was fit and no attack or final detector result was recalculated.

## Sources and method

The publisher's [CompPhish v4 record](https://data.mendeley.com/datasets/fmbs4kp9wz/4) identifies DOI `10.17632/fmbs4kp9wz.4`, CC BY 4.0, 15,358 URL/HTML pairs, 7,204 phishing and 8,154 legitimate rows, and different acquisition sources by class. The locally supplied publisher README describes the HTML as unsanitized. This implementation handled each archived member as inert bytes, checked its ZIP CRC while reading, and made no URL requests or HTML execution.

`compphish-fyp audit-data` independently read the mapping, feature table, data dictionary, and HTML ZIP. It used pinned `openpyxl==3.1.5` and `tldextract==5.2.0` with the bundled suffix list and no suffix-list network fetch. It recomputed exact HTML SHA-256 hashes and the PoC's normalized HTML-template fingerprint, then joined records by the serial in the mapping. Connected components merged records sharing either the registered domain or normalized template. The program compared every recomputed domain key, template key, and connected-group ID with the frozen PoC group manifest, then checked original and newer split membership and counts. The release manifest supplied expected file sizes and SHA-256 hashes; the PoC aggregate and split-stat manifests supplied independent comparison targets.

The command can be rerun with licensed local inputs:

```sh
.venv/bin/compphish-fyp audit-data \
  --config configs/data_audit_v1.json \
  --raw-dir /path/to/compphish_v4 \
  --poc-manifest-dir /path/to/fyp-poc/data/manifests \
  --output-dir .runs/step03-audit
```

Use an empty output directory. The public aggregate omits row values and local paths; the ignored run manifest records the source locations, code revision, environment, configuration hash, source-manifest hashes, and aggregate hash.

## Observed results

| Check | Result |
| --- | ---: |
| Required publisher files matching size and SHA-256 | 7/7 |
| Mapping rows; phishing / legitimate | 15,358; 7,204 / 8,154 |
| Feature-table rows, registered feature columns, row URL/label mismatches, missing feature cells | 15,358; 70; 0 / 0; 0 |
| HTML members; missing/extra/unsafe members | 15,358; 0 |
| Distinct exact HTML contents; duplicate-content rows | 13,180; 2,178 |
| Exact URL + HTML + label duplicates excluded; retained rows | 3; 15,355 |
| Exact duplicate URL rows; normalized duplicate URL rows | 7; 101 |
| Mixed-label exact-HTML groups and their rows | 8; 241 |
| Connected domain/template groups; mismatched group IDs | 10,318; 0 |
| Mixed-label connected groups; largest group; groups above 100 rows | 29; 337; 12 |
| Original split row mismatches / connected-group overlap | 0 / 0 |
| Newer split row mismatches / connected-group overlap | 0 / 0 |
| Newer test rows outside original train groups | 0 |

The original primary rows are 9,214 train, 2,303 development, 1,535 method validation, and 2,303 final. The newer same-archive allocation has 8,108 train, 5,405 development, and 1,842 test rows. Both saved allocations are group-atomic under the recomputed rule. The newer test drew from original train groups; this validates the recorded lineage, **not** independence from the dataset or earlier research choices.

The 2,178 rows sharing exact HTML are not 2,178 removable duplicate observations under the declared policy. The exclusion rule removes only repeated combinations of **exact URL, exact HTML, and the same label**. Distinct URL/page pairs and mixed-label HTML groups remain. Replacing this policy with HTML-only deduplication would change the cohort and the paper's denominators.

## Limits and next gate

The mapping and feature table have no row-level source or collection-time column. The publisher identifies phishing sources as PhishTank/OpenPhish and legitimate sources as DataForSEO; because class and acquisition differ, group separation cannot establish cross-source detection. The README's collection period is a dataset-level statement, not per-record timestamps. No temporal holdout can be built from these fields. The connected domain/template rule is a documented leakage proxy; it cannot prove that separate groups are unrelated campaigns.

The available CompPhish v4 archive and both PoC evaluations have already informed the research. This audit did not discover a newly collected independent cohort and did not generate a fresh confirmatory split. Any new same-archive analyses should be labelled exploratory unless their dependence is handled in a prospectively frozen design. The actual supervisor acceptance record for the proposed extension has not been independently inspected; verify that scope before a new data-dependent evaluation or publication claim.

Step 4 can use these verified inputs to independently recompute the model's twelve source-derived features. Its audit must preserve the original split and source-derived semantics, and must investigate the HTML feature discrepancies already noted in the PoC. The original final outcomes remain frozen.
