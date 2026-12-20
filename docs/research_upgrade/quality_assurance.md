# Implementation quality assurance (20 December 2026)

**Status: PASS for read-only verification code; PARTIAL for broader reproducibility.** The verifier was run only on saved historical observations and original aggregate/manifests. It made no model prediction or detector query, did not read raw URLs/HTML, did not retrain, and did not inspect the reserved Phish360 attack holdout.

| Check executed | Result |
| --- | --- |
| `git diff --check` and staged diff check | PASS; no whitespace error. |
| `.venv/bin/python -m unittest discover -s tests -v` | PASS: 39 tests, 0 failures/errors. Includes three new tests for group resampling multiplicity, deterministic ordering and rejection of invalid binary outcomes. |
| `audit/verify_original_vector_saved.py` on original local PoC records | PASS: all Step 11 freeze-bound hashes, saved log digest, original split/group isolation, 1,348 model/start records, four-cell counts, point estimates and both 10,000-draw endpoints match historical results. M–R hashes/split and aggregate discordance arithmetic pass; M–R matched rows/intervals are **not** replayed. |
| `cmp` of fresh verifier JSON and committed `original_vector_verification.json` | PASS: byte-identical with Python 3.14.5 / NumPy 2.4.4. |
| JSON parse of inventory, claim ledger and verification output | PASS. |
| Existing Step 15 saved-evidence verifier rerun on local development inputs | PASS: output SHA-256 `b655cbe9dc8dc3e1994a40dc2fe118478936a7cc3ccbe2028a9d313ccfd43f83`, matching committed derived audit. |
| Existing Step 18 B checker rerun on local development traces | PASS via `python -m audit.verify_bounded_cue`; paired controls V/F/R/M checked, held-out outcomes read flag false. Output SHA-256 `55372bce3867b1293222ec565101594b4785159eebf5f1b05bc9c40b29f70c82`. |
| First direct Step 18 checker invocation | **FAIL** with `ModuleNotFoundError: No module named 'audit'` because the module was launched as a file. Module invocation passed. This invocation issue did not affect any saved research output. |
| Changed-file and privacy review | PASS: new audit code, tests, aggregate-only JSON and documentation only. No old config, result, model, raw URL/HTML or private trace changed or committed. |

The grouped-bootstrap replay uses 10,000 draws over at most 268 groups per model and ran in a fraction of a second on the current CPU environment; no GPU or paid service was used. This does not prove that any future dataset intake or model training will fit the same resource budget. Model fitting, source feature extraction, historical query histories and independent reviewer execution remain untested or unavailable here.
