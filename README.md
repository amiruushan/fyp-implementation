# CompPhish FYP implementation

This repository contains the offline research implementation and draft final-paper artifacts for the CompPhish FYP. The older PoC results are frozen historical reports; their original paired rows and bootstrap inputs are not present here. This repository does not replace or revise those results.

For current status, read the [roadmap](ROADMAP.md), [Step 15 development attacks](docs/step-15-phish360-development-attacks.md), [Step 17 representation diagnostic](docs/step-17-phish360-representation-bridge.md), [saved-evidence audit](docs/audit-2026-12-18-saved-evidence.md), and [Step 18 bounded-cue development result](docs/step-18-bounded-cue-development-results.md). The [Step 19 protocol](docs/step-19-compphish-vector-studies-protocol.md) and [results](docs/step-19-compphish-vector-studies-results.md) cover a rerun of the two CompPhish matched cue studies on feature vectors. It is not a new confirmation. [Step 20](docs/step-20-cue-aware-vector-results.md) finds no material benefit from a cue for an attacker already trained on verdicts, and [Step 21](docs/step-21-phish360-cue-aware-source-results.md) stopped at its design stage. Step 18 remains exploratory and fails its reachable-headroom feasibility check. [Step 22](docs/step-22-verdict-cost-results.md) and [Step 23](docs/step-23-verdict-cost-followup-results.md) are inconclusive, [Step 24](docs/step-24-saved-result-reanalysis.md) is a post hoc reanalysis, and [Step 25](docs/step-25-first-cue-loss-results.md) and [Step 26](docs/step-26-detector-rotation-results.md) are exploratory. [Step 27](docs/step-27-confirmatory-rotation-results.md) is a prospective test of detector rotation on the reserved Phish360 pages. They were opened once for it, on 27 December 2026, and are now used up. Reports of earlier steps that call these pages closed, sealed or unopened describe the time before Step 27.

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
