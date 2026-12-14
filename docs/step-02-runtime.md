# Step 2: reproducible runtime and synthetic smoke check

The implementation now has a small Python package with a command-line entry point, strict versioned smoke configuration, provenance hashing, environment capture, and structured JSON output. The smoke stage uses six inert synthetic records. It never reads the CompPhish archive or calls a detector.

## Run from a clean checkout

Python 3.14 is required. Create a fresh environment and install only the package for this smoke check:

```sh
python3.14 -m venv .venv
.venv/bin/python -m pip install -r requirements/research-macos-arm64-py314.lock
.venv/bin/python -m pip install --no-index --no-build-isolation --no-deps -e .
.venv/bin/compphish-fyp smoke --config configs/smoke_v1.json --output-dir .runs/smoke-01
```

Use a new `--output-dir` for each run. The stage refuses to write into a nonempty output directory. It creates separate `raw/`, `intermediate/`, `results/`, and `logs/` directories. `raw/` is empty; `intermediate/` contains only synthetic records. The result includes row, group, partition, and label counts. The manifest records config and output hashes, code revision and dirty state, UTC time, seed, command arguments, Python/platform details, and installed versions of the planned research packages. `logs/events.jsonl` contains one structured completion event. `.runs/`, raw data, private data, row-level output, and virtual environments are Git ignored.

The package base has no external runtime dependencies. The `research` optional extra in `pyproject.toml` pins the PoC's direct parser and model package versions. `requirements/research-macos-arm64-py314.lock` records every installed direct and transitive research dependency version from the new isolated environment, excluding pip and this editable project. It is a **version lock for this platform**, not a wheel-hash lock and not proof of either PoC test's historical execution environment. Before a new detector run, the lock and package versions must be checked again on that run's actual host and frozen with its protocol.

The build backend is pinned to `setuptools==82.0.1` and included in the lock. Fetching the locked packages requires access to a package index; the later editable install above was verified with `--no-index` in an isolated virtual environment. For a smaller smoke-only installation, install just `setuptools==82.0.1` before the editable package. If a package index is unavailable, the standard-library smoke code can still be run without installation using `PYTHONPATH=src python3.14 -m compphish_impl smoke ...`; this checks execution but not packaging.

## Acceptance checks

- A fresh virtual environment can install the package and run the CLI without opening real dataset files.
- The six synthetic rows remain in three disjoint groups across train, development, and test.
- Repeating the stage with the same config in a different output directory yields the same synthetic-record hash and summary; provenance timestamps and paths may differ.
- A group assigned to two partitions or a repeated row ID is rejected before any output directory is created.
- A nonempty output directory is rejected rather than overwritten.

## Observed verification on 14 December 2026

An isolated Python 3.14.5 virtual environment installed the pinned build backend, package, and `research` extra. The installed CLI completed the six-row smoke run; an isolated source invocation and a second offline editable-install invocation also completed. All three runs produced the same synthetic records SHA-256, `c2d2c6df069e52ebe19480ecd6d920057d68bbab0bf35ea70283001b8fe696cb`, and identical aggregate summaries. Each reported six rows, three groups, two rows per partition, and three rows per label. The `raw/` directories were empty. Group leakage, duplicate row IDs, and nonempty output directories were rejected with exit status 2. No real dataset file was opened by the smoke command.

The version lock was then installed into a **second fresh virtual environment**, followed by the editable package. All 19 locked package versions matched that installation, `pip check` found no broken requirements, and its smoke summary was byte-identical to the three earlier summaries. The lock does not pin wheel hashes, macOS build, or historical PoC execution versions; each new research run must retain its own environment manifest.

The next step is the licensed data and group audit, subject to the Step 1 ethics and data-handling decision. No new attack experiment is authorized by this smoke check.
