# Original CompPhish vector evidence: availability audit (18 December 2026)

This is a **documentation-only follow-up** to [the saved-evidence audit](audit-2026-12-18-saved-evidence.md). It uses the implementation repository's `main` at `c9a1efd65110b8305f5d4c842403c74f82f3d72a` and the existing manuscript. The `v1.0.0` tag resolves to `fbe82288aa356793c98cdbd7b9c9ffeb699a9164`. The prior audit already checked `main` and this project's local `.runs`; this follow-up did **not** search them again for original vector records. It did not inspect `fyp-poc`, run an attack, score a final row, retrain, assign a cue, or open the reserved Phish360 attack holdout. No historical file was changed.

## New locations checked

Paths below are local search locations, **not** proposed public release paths. SHA-256 values identify the inspected archive or representative provenance file. No raw phishing row is listed here.

| Location searched | Provenance and SHA-256 | Finding and relationship to original vector studies |
| --- | --- | --- |
| `/Users/amiruushan/Documents/Final Year/FYP/implementations - December/data.zip` | Export archive, `29f129c72396f79d109ad56e539b18f67f34729dff6cd0f34d59a6cfefd40832` | Fifteen Step 03–17 aggregate JSON files and a README. All fifteen JSON files are byte-identical to their tracked implementation counterparts. No original M–S/M–R paired rows, group assignments, bootstrap inputs, model, freeze manifest or access log. |
| `/Users/amiruushan/Documents/Final Year/FYP/implementations - December/data/` | Exported README, `eaf20b460c7127c0b5b2e58829d11c5140eaa7b33d5d0705f235956fbd0b9e3d` | Same fifteen later aggregate files. The README identifies implementation commit `fbe82288aa356793c98cdbd7b9c9ffeb699a9164` and explicitly excludes raw data, private row traces and models. It is a later aggregate export, not original vector evidence. |
| `/Users/amiruushan/Downloads/fyp-implementation-main/` | Downloaded repository snapshot; README `a3145456c17e09dae42951b5c24f470539f5b8bc2b9138ea67fd85966cf72aaa` | Source, docs, paper and the same fifteen aggregate manifests; each manifest is byte-identical to the tracked file. No `.runs` or original vector evidence. A copied implementation tree cannot establish a historical evaluation freeze. |
| `/Users/amiruushan/Documents/Final Year/FYP/FYP Implementations/` | Earlier week-one practice project; README `5f651581fb6865ee0b1c1554e2d29d0c638cc2f190a3ef53e844aa4912d5a51d` | Its README says it has no disclosure policies or attacks. The project inventory showed practice scripts and sample data, not either CompPhish vector evaluation. The sample data were not opened or exported. |
| `~/Downloads` and `~/Desktop`, shallow file inventory | Local folders; no single file hash applies | The downloaded implementation snapshot above and concept-note PDFs were the only plausible research items in that inventory. The PDFs are descriptions, not saved evaluation observations. |
| `/Volumes` | Mounted `Macintosh HD` (root alias), `Recovery` and a Zotero application installer | No mounted external research archive. The root alias was not treated as a second evidence source. |

**Authentic original records newly found: none.** A matching aggregate filename in an implementation export is not the original vector result manifest from the historical evaluation. The four original comparisons therefore remain unreplayable from evidence available to this implementation project. The earlier audit's missing-record finding stands.

## What the reported numbers support

The manuscript (`paper/manuscript.tex`, SHA-256 `2ce86f8f0faf0da53fc16acca5393b7f86f5fbbc60768ad788e7eae008e864eb`) and the later claim ledger (`docs/step-01-claim-ledger.md`, SHA-256 `e4599955aec4f35dfdd19cf2a0887fc3676a2c8fc19fcff29abe4085fd2211e7`) provide the numbers below. They are later **reports**, not original saved paired observations or bootstrap inputs. The point-effect check is only `(M-only minus comparator-only) / matched rows × 100`; it cannot validate the four cells, eligibility, group membership, or interval endpoints.

| Historical contrast at five total queries | Reported matched rows / groups | Reported discordance (M-only / other-only) | Decimal arithmetic from reported counts, points | Reported adjusted 97.5% interval, points | Evidence classification |
| --- | ---: | ---: | ---: | ---: | --- |
| Original M–S, logistic | 344 / 268 | 193 / 10 | 53.197674 → 53.20 | [45.79, 60.56] | **4. Currently unreconstructable**; arithmetic internally consistent only |
| Original M–S, boosting | 299 / 237 | 43 / 2 | 13.712375 → 13.71 | [8.87, 18.75] | **4. Currently unreconstructable**; arithmetic internally consistent only |
| Second study M–R, logistic | 198 / 75 | 85 / 2 | 41.919192 → 41.92 | [17.86, 55.56] | **4. Currently unreconstructable**; arithmetic internally consistent only |
| Second study M–R, boosting | 218 / 72 | 18 / 3 | 6.880734 → 6.88 | [0.46, 15.92] | **4. Currently unreconstructable**; arithmetic internally consistent only |

The intervals above are **reported, not independently replayed**. The original connected-group identifiers, row outcomes, group insertion order, bootstrap inputs or saved draws, and original analysis settings are unavailable here. The manuscript describes 10,000 group-resampling draws and adjusted percentile intervals for the original M–S analysis, but that description is insufficient to recreate the original draw stream or verify any endpoint. No substitute bootstrap was run.

The second study's *reported* 75 and 72 groups are below its 200-group minimum. Its reported logistic interval has half-width `(55.56 − 17.86)/2 = 18.85` points, above the eight-point precision target. Boosting's reported half-width is `(15.92 − 0.46)/2 = 7.73` points. These are arithmetic checks of the manuscript, not verification of the underlying group counts or uncertainty calculation. The earlier adequacy failure cannot be attributed to, or repaired by, an implementation edit on this evidence.

### Verification classes in this repository

1. **Replayed from original saved observations:** none of the original CompPhish vector results. The separate Step 15 Phish360 *development* attack has a saved-trace replay in the preceding audit; it does not verify these vector studies.
2. **Checked from saved aggregate values:** later implementation studies have public aggregates. No original vector result aggregate is present in this repository. The four discordance calculations above are checks of later manuscript transcriptions only.
3. **Dependent on private records:** full replay of the later implementation's source-edit and Phish360 development analyses requires its ignored local evidence, as described in the preceding audit. This is a different population and protocol.
4. **Currently unreconstructable:** the four original vector estimates, their eligibility and group counts, query accounting, paired four-cell outcomes, and intervals. Original first-outcome-access chronology is also unreconstructable here.

## Chronology and missing evidence

The claim ledger was committed at `b828b738fbc4c11d0800a4966eede2d279c25227` on 14 December 2026 00:06:53 +05:30. `paper/STEP09_AUDIT.md` was committed at `307044534737bb0e5cebff755cee4d5210a6af79` on 14 December 2026 23:19:02 +05:30. The present manuscript version was committed at `796d4b195ac83abacf77bb6268a1d2bb7b55036b` on 15 December 2026 10:46:10 +05:30. The exported data README names the later `v1.0.0` implementation commit. These dates document *later accounts and copies*; none proves when either historical vector configuration was fixed or when its outcomes were first opened. The Step 9 audit's description of those numbers as verified is not independently substantiated by original vector records **in this repository**.

Required for an authentic replay: original per-start paired verdicts by budget, exclusions and eligible-start records, original connected-group IDs, original bootstrap inputs and analysis code/configuration (including seed, draws, group ordering and percentile convention), original frozen models/configurations with hash bindings, and dated freeze and first-access evidence. None was recovered in the new locations. A manifest written now would document today's inventory only and cannot prove a past freeze. The original study's training exposure to later evaluation groups and group disjointness likewise cannot be checked here.

No read-only original-vector verifier was added: without paired outcomes **and** their original group IDs, it would either be unable to run or would invite a reconstructed data set to be mistaken for historical evidence. The existing Phish360 verifier was left intact.

## Reproduction of this limited check

From this repository root, the following commands read reported values and file identities only. They make no detector or attack calls:

```sh
git rev-parse main v1.0.0
shasum -a 256 paper/manuscript.tex docs/step-01-claim-ledger.md
shasum -a 256 '/Users/amiruushan/Documents/Final Year/FYP/implementations - December/data.zip'
python3 - <<'PY'
from decimal import Decimal
for name, n, m_only, other_only in [
    ('M-S logistic', 344, 193, 10),
    ('M-S boosting', 299, 43, 2),
    ('M-R logistic', 198, 85, 2),
    ('M-R boosting', 218, 18, 3),
]:
    print(name, (Decimal(m_only - other_only) * 100 / Decimal(n)))
PY
```

Expected point-effect output, in order: `53.19767441860465116279069767`, `13.71237458193979933110367893`, `41.91919191919191919191919192`, `6.880733944954128440366972477`. These equations are transparent but **are not a replay of the vector evaluations**.

## Paper wording and release boundary

Suggested manuscript-ready reproducibility wording (the manuscript is **not edited** in this task):

> The original CompPhish vector-study results are retained as historically reported. In the available implementation repository and newly checked local exports, we could verify that the published discordance counts yield the stated paired point differences, but the original paired row outcomes, connected-group assignments, bootstrap inputs, frozen configurations and dated first-access records were unavailable. Consequently, we could not independently replay the matched eligibility, group counts, query histories or confidence intervals; the intervals remain reported values. This limitation does not affect the separate replay of saved Phish360 development traces, which uses a different cohort and protocol. The later random-cue vector study also missed its prespecified 200-group minimum, and its logistic interval missed the eight-point half-width target.

Only this documentation and the already public aggregate inventory could be considered for a future release after a rights and disclosure review. There is **no newly authenticated original vector observation to release**. Raw URLs/HTML, private row traces, model binaries and third-party data remain outside public scope pending review. No release or DOI was created. This audit makes the reproducibility limitation precise; it does **not** fully resolve the missing-evidence failure or change the scientific status of the historical results.
