# CompPhish FYP implementation

This repository will hold the offline research implementation and final-paper artifacts for the CompPhish FYP. Work proceeds in reviewed steps. The source PoC and its frozen results are in [amiruushan/fyp-poc](https://github.com/amiruushan/fyp-poc); this repository does not replace or revise those results.

Start with the [roadmap](ROADMAP.md) and the reports for [Step 1](docs/step-01-research-contract.md), [Step 2](docs/step-02-runtime.md), [Step 3](docs/step-03-data-audit.md), [Step 4](docs/step-04-feature-edit-audit.md), [Step 5](docs/step-05-detector-baselines.md), [Step 6](docs/step-06-cues-and-interfaces.md), [Step 7](docs/step-07-offline-source-attacks.md), the [Step 8 pilot and gate decision](docs/step-08-pilot-and-freeze-decision.md), the [independent-cohort feasibility follow-up](docs/step-08b-independent-cohort-feasibility.md), the [Step 9 manuscript audit](paper/STEP09_AUDIT.md), and the [Step 10 independent-cohort intake decision](docs/step-10-independent-cohort-intake.md). The current archive does not support a new confirmatory run. Method-validation and final attack outcomes remain unopened.

The Step 2 smoke command uses only inert synthetic records:

```sh
python3.14 -m venv .venv
.venv/bin/python -m pip install -r requirements/research-macos-arm64-py314.lock
.venv/bin/python -m pip install --no-index --no-build-isolation --no-deps -e .
.venv/bin/compphish-fyp smoke --config configs/smoke_v1.json --output-dir .runs/smoke-01
```

The run writes a synthetic data file, aggregate, structured event log, and provenance manifest under the ignored output directory. Use a new output directory for each run.

The lock records a resolved macOS arm64/Python 3.14 research environment. The smoke command itself has no third-party runtime imports; see the [runtime guide](docs/step-02-runtime.md) for the smaller smoke-only install and the lock's limits.

The Step 3 `audit-data` command reads a locally obtained CompPhish v4 archive and the PoC's frozen manifests. It writes only aggregate counts and hashes. Its verified aggregate is in [data/manifests/step03_data_audit_aggregate.json](data/manifests/step03_data_audit_aggregate.json); the local run manifest, which includes machine-specific paths, stays ignored.
