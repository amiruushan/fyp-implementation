# Reproducibility upgrade package v0.1 (review candidate)

This is a **versioned documentation and read-only verification package**, not a new research release or independent test. The historical `main`, PoC files, frozen outputs and manuscript are untouched. The package targets authorised researchers with the original private PoC selected-row CSV. It is not self-contained for outsiders: the CSV, models, raw source data and Phish360 traces remain private.

| Component | Purpose |
| --- | --- |
| `current_state_audit.md` | Implementation stage, evidence quality, limits and next work |
| `artifact_recovery_report.md`, `missing_artifacts.md`, `artifact_inventory.json` | PoC recovery, provenance, checksums and absent inputs |
| `reproducibility_audit.md`, `original_vector_verification.json` | Exact original M–S five-query replay and separate M–R aggregate checks |
| `confirmatory_evaluation_protocol.md`, `independent_dataset_assessment.md` | Prospective **draft** design and cohort feasibility; no approved experiment |
| `phish360_evidence_preservation.md` | Development no-go and sealed holdout status |
| `statistical_adequacy.md` | Original and development gates with their distinct denominators |
| `evidence_assessment_methodology.md`, `claim_ledger.json`, `claim_validation_checklist.md` | Claim-specific evidence boundaries |
| `quality_assurance.md`, `manuscript_recommendations.md` | Executed checks and evidence-backed later paper edits |
| `final_status.md` | Phase classifications, corrective-action table and strict present assessment |
| `audit/verify_original_vector_saved.py`, `tests/test_original_vector_saved.py` | Read-only verifier and integrity tests, located at repository root |

## Exact local check

Use the repository's pinned macOS arm64/Python 3.14 environment (`requirements/research-macos-arm64-py314.lock`). The verified local run used Python 3.14.5 and NumPy 2.4.4. From the implementation root:

```sh
.venv/bin/python audit/verify_original_vector_saved.py \
  --poc-root '/Users/amiruushan/Documents/Final Year/FYP/New 21/fyp-poc' \
  --output /private/tmp/original_vector_verification.json
cmp /private/tmp/original_vector_verification.json \
  docs/research_upgrade/original_vector_verification.json
.venv/bin/python -m unittest tests/test_original_vector_saved.py -v
```

The verifier reads the historical PoC log and split, validates SHA-256 bindings to the original results and freeze, recomputes paired cells and original grouped intervals, and writes **aggregate-only** JSON. It does not run an attack or inspect reserved Phish360 outcomes. An independent researcher may substitute the path to an authorised byte-identical PoC evidence collection; the input hashes in `original_vector_verification.json` must match. A mismatch is a stop, not a reason to adjust expected values.

The existing saved Phish360 replay commands live in `docs/audit-2026-12-18-saved-evidence.md`. Those inputs are separate. The original M–R interval cannot be replayed without its missing matched-row/group records. The verified DOI archive contents are not available from this environment; see `artifact_recovery_report.md`.

## Publication and safety boundary

The package is **release-ready for review of its documentation and aggregate-only code/output**, not approved for publication. Before any GitHub or Zenodo release, an authorised human must review licensing of CompPhish, Phish360 and any candidate cohort; the institutional ethics determination; whether group-linked sufficient statistics could identify a source; sensitive evasion detail; citation metadata and DOI file inventories. Do not include original CSVs, raw URLs/HTML, candidate traces, model binaries or third-party archives by default. No release or DOI is created by this branch.

Suggested citation until an actual reviewed version exists: cite the historical PoC and implementation by their verified repository commit/tag, and cite any Zenodo DOI only after its metadata and file inventory have been independently checked. This branch is a proposed verification package, not a replacement for the existing releases.
