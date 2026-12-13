# Step 1: claim-to-artifact ledger

All rates below are within the frozen CompPhish v4 study indicated. Original and newer fitted detectors and matched populations are separate. The manuscript is a draft; the JSON aggregates and freeze manifests are the numerical records.

| Claim | Owning artifact in `amiruushan/fyp-poc` | Population and observed value | Boundary |
| --- | --- | --- | --- |
| Dataset and original split | `data/manifests/compphish_v4_release.json`; `compphish_v4_split_stats.json` | 15,358 release rows; 15,355 retained; 10,318 connected groups; original final 2,303 rows | One archive; class-source acquisition differs; no verified row timestamps |
| Original detector context | `data/manifests/compphish_v4_final_results.json` | Logistic: 26/1,223 false positives, 589/1,080 detected phishing. Boosting: 27/1,223 false positives, 759/1,080 detected phishing | FPR target chosen on development; not a population guarantee |
| Original primary M-family minus first-available S | `configs/experiment_protocol_v3.json`; `data/manifests/compphish_v4_final_freeze.json`; `compphish_v4_final_results.json` | One changed coordinate, five total binary queries. Logistic: 344 rows/268 groups, +53.20 points, adjusted 97.5% interval +45.79 to +60.56. Boosting: 299 rows/237 groups, +13.71, interval +8.87 to +18.75 | Eligible detected starts only; coverage 344/589 and 299/759; abstract-vector flip |
| Original source-feature audit | `data/manifests/compphish_v4_final_results.json` | 27,636 source-derived feature comparisons on 2,303 final rows, zero mismatches | Checks source extraction, not edited artifacts, labels, or page function |
| Newer detector context | `data/manifests/compphish_v4_random_cue_final_results.json` | 1,842 test rows, 864 phishing and 978 benign. Logistic: 26/978 false positives, 484/864 detected phishing. Boosting: 26/978 false positives, 511/864 detected phishing | Different fitted models and group-held-out same archive; do not pool with original |
| Newer primary M minus seeded distinct random R | `configs/random_cue_evaluation_frozen_v2.json`; `data/manifests/compphish_v4_random_cue_freeze.json`; `compphish_v4_random_cue_final_results.json` | One changed coordinate, five total binary queries. Logistic: 198 rows/75 groups, +41.92 points, adjusted 97.5% interval +17.86 to +55.56; M-only 85, R-only 2. Boosting: 218 rows/72 groups, +6.88, interval +0.46 to +15.92; M-only 18, R-only 3 | Coverage 198/484 and 218/511. Both matched-group counts miss planned 200; logistic interval misses planned 8-point half-width |
| Newer budget sensitivity | `data/manifests/compphish_v4_random_cue_final_results.json` | On the same matched rows, F/R/M bypass rates coincide by 20 total queries: 98.99% logistic, 98.62% boosting | Descriptive budget cells; not separate confirmatory tests |
| Raw-artifact feasibility and human benefit | No completed PoC artifact | Not measured | Do not infer valid URLs, working websites, user comprehension, or a protective disclosure policy |

## Verification performed during Step 1

- The seven used local raw files match the release manifest's size and SHA-256. The optional creator bundle is absent.
- All ten original freeze artifacts and all nine newer non-model freeze inputs match their recorded SHA-256; both newer model files also match. The original row log matches the hash recorded in the original aggregate.
- The paper-linked commit is an ancestor of the clean local PoC checkout, with no tracked-file differences from it. No training or attack evaluator was run during this audit.
- The newer aggregate records paired discordances and group-bootstrap endpoints, but its evaluator does not retain a row-level outcome file. Recomputing its exact interval from the public aggregate alone is therefore unavailable.

## Sources

- Supplied concept note and manuscript, identified by digest in [the research contract](step-01-research-contract.md).
- [Original aggregate](https://github.com/amiruushan/fyp-poc/blob/main/data/manifests/compphish_v4_final_results.json) and [newer aggregate](https://github.com/amiruushan/fyp-poc/blob/0a02272b5c9b00a5ca8c1666af9f0c8ba5febb70/data/manifests/compphish_v4_random_cue_final_results.json).
- [Newer frozen protocol](https://github.com/amiruushan/fyp-poc/blob/0a02272b5c9b00a5ca8c1666af9f0c8ba5febb70/configs/random_cue_evaluation_frozen_v2.json) and [newer freeze](https://github.com/amiruushan/fyp-poc/blob/0a02272b5c9b00a5ca8c1666af9f0c8ba5febb70/data/manifests/compphish_v4_random_cue_freeze.json).
