"""Build reduced page-level CompPhish results that can be reviewed for sharing.

Pages and groups get fresh random numbers in every file, and the numbering is
never saved. Identifiers, feature values, changes and query histories are left
out. Phish360 records are not read. Nothing is uploaded.
"""

from __future__ import annotations

import argparse
import csv
import json
import random
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np

from .cue_aware_verification import page_rates, recount
from .saved_result_reanalysis import DETECTORS, Groups, read_rows

REPO_ROOT = Path(__file__).resolve().parents[2]
LIMITS = (2, 3, 5, 10, 20)
VECTOR_LIMITS = (5, 10, 20, 40)
# The Step 7 records call the verdict-trained order V; the paper calls it T.
SOURCE_ARMS = {"V": "T", "M": "M", "F": "F", "R_unrestricted": "R", "R_distinct": "R-distinct", "G": "G"}
FILES = {"source": "compphish_source_edits.csv", "matched": "compphish_vector_studies.csv",
         "trained": "compphish_verdict_trained.csv"}


class SharingError(ValueError):
    """A reduced table differs from the published totals or holds an unexpected value."""


def _require(ok: bool, message: str) -> None:
    if not ok:
        raise SharingError(message)


def renumber(names) -> dict:
    """Random numbers from the system's entropy source, so the mapping cannot be rebuilt."""
    names = sorted(set(names))
    numbers = list(range(1, len(names) + 1))
    random.SystemRandom().shuffle(numbers)
    return dict(zip(names, numbers))


def _finish(rows: list[dict]) -> list[dict]:
    pages, groups = renumber(row["page"] for row in rows), renumber(row["group"] for row in rows)
    rows = [{**row, "page": pages[row["page"]], "group": groups[row["group"]]} for row in rows]
    return sorted(rows, key=lambda row: tuple(map(str, (row.get("study", ""), row["detector"], row["arm"])))
                  + (row["page"],))


def source_table(traces: list[dict], aggregate: dict) -> list[dict]:
    table: dict = {}
    for trace in traces:
        key = trace["serial"], trace["model"], trace["arm"]
        row = table.setdefault(key, {"page": trace["serial"], "group": trace["group"], "detector": trace["model"],
                                     "arm": SOURCE_ARMS[trace["arm"]]})
        row[f"flipped_{trace['budget']}"] = int(trace["success"])
    totals = Counter()
    for (_, model, arm), row in table.items():
        for limit in LIMITS:
            totals[model, arm, limit] += row[f"flipped_{limit}"]
    for (model, arm, limit), count in totals.items():
        _require(count == aggregate["models"][model]["arms"][arm][str(limit)]["successes"], "Step 7 total mismatch")
    return _finish(list(table.values()))


def matched_table(traces: list[dict], aggregate: dict) -> list[dict]:
    rows = []
    for trace in traces:
        for arm, saved in trace["arms"].items():
            rows.append({"page": (trace["study"], trace["serial"]), "group": (trace["study"], trace["group"]),
                         "study": trace["study"], "detector": trace["model"], "arm": arm.replace("_", "-"),
                         "matched": int(trace["matched"]),
                         **{f"flipped_{limit}": int(saved["cells"][f"1x{limit}"][0]) for limit in VECTOR_LIMITS}})
    for study, result in aggregate["studies"].items():
        for model, published in result["models"].items():
            for arm, cells in published["matched_arms"].items():
                chosen = [row for row in rows if row["matched"] and (row["study"], row["detector"], row["arm"])
                          == (study, model, arm.replace("_", "-"))]
                _require(len(chosen) == published["matched_rows"], "Step 19 page mismatch")
                for limit in VECTOR_LIMITS:
                    _require(sum(row[f"flipped_{limit}"] for row in chosen) == cells[f"1x{limit}"]["successes"],
                             "Step 19 total mismatch")
    return _finish(rows)


def trained_table(pages: list[dict], orders: list[dict], aggregate: dict) -> list[dict]:
    rows = []
    for model in DETECTORS:
        mine = [page for page in pages if page["model"] == model]
        queries = recount(mine, [row for row in orders if row["model"] == model], max(LIMITS))
        for arm, runs in queries.items():
            shares = {limit: page_rates(runs, limit) for limit in LIMITS}
            for limit in LIMITS:
                _require(abs(100 * float(np.mean(shares[limit]))
                             - aggregate["detectors"][model]["arms"][arm]["success_percent"][str(limit)]) < 1e-9,
                         "Step 20 rate mismatch")
            rows += [{"page": page["serial"], "group": page["group"], "detector": model, "arm": arm.replace("_", "-"),
                      "draws": len(runs), **{f"flipped_{limit}": round(shares[limit][i], 4) for limit in LIMITS}}
                     for i, page in enumerate(mine)]
    return _finish(rows)


def check_reduced(rows: list[dict]) -> None:
    """Only plain numbers and the known labels may appear."""
    labels = {*DETECTORS, "url_char_numeric", "first_available", "random_distinct"}
    columns = {"page", "group", "study", "detector", "arm", "matched", "draws"}
    arms = {*SOURCE_ARMS.values(), "V", "S", "M-global", "figa-order", "perfect-hint", "forced-cue",
            *(f"untrained-{name}" for name in ("none", "cue")),
            *(f"trained-{name}" for name in ("none", "one-cue", "random-cue", "top-three", "shap-three", "lime-three"))}
    for row in rows:
        for column, value in row.items():
            _require(column in columns or column.startswith("flipped_"), f"Unexpected column {column}")
            if column == "arm":
                _require(value in arms, "Unexpected arm")
            elif column in ("detector", "study"):
                _require(value in labels, "Unexpected label")
            elif column in ("page", "group", "draws"):
                _require(type(value) is int, "Unexpected identifier")
            else:
                _require(0 <= value <= 1, "Unexpected outcome")


def difference(rows: list[dict], first: str, second: str, limit: int, level: float, **chosen) -> dict:
    """Recompute a paired contrast from the reduced table alone."""
    outcomes: dict = defaultdict(dict)
    group = {}
    for row in rows:
        if all(row[key] == value for key, value in chosen.items()) and row["arm"] in (first, second):
            outcomes[row["page"]][row["arm"]] = row[f"flipped_{limit}"]
            group[row["page"]] = row["group"]
    pages = sorted(outcomes)
    result = Groups([str(group[page]) for page in pages]).mean(
        [outcomes[page][first] - outcomes[page][second] for page in pages], level)
    return {"pages": len(pages), "points": round(result["points"], 2),
            "interval": [round(end, 2) for end in result["interval"]]}


def unique_patterns(rows: list[dict]) -> dict:
    """How many pages have a combination of results that no other page has."""
    pattern = defaultdict(list)
    for row in rows:
        pattern[row["page"]].append(tuple(str(value) for key, value in row.items() if key not in ("page", "group")))
    counts = Counter(tuple(sorted(value)) for value in pattern.values())
    return {"pages": len(pattern), "pages_with_a_unique_pattern": sum(count == 1 for count in counts.values())}


README = """# Page-level CompPhish results (reduced)

**For review. Not published.** These tables hold outcomes only. They come from saved results; no detector was run again.

| File | Study |
| --- | --- |
| `compphish_source_edits.csv` | Source edits on development pages (Step 7) |
| `compphish_vector_studies.csv` | First-available and random-cue vector studies, one changed feature (Step 19) |
| `compphish_verdict_trained.csv` | Untrained and verdict-trained attackers (Step 20) |

## Columns

- `page`, `group`: random numbers, new in each file. They cannot be matched between files or to CompPhish rows by number.
- `detector`, `study`: names used in the paper's repository.
- `arm`: the attacker or cue rule. In the source-edit file, `T` is the verdict-trained order.
- `matched`: 1 if the page belongs to the matched comparison (vector studies only).
- `draws`: number of repeated runs averaged (verdict-trained file only).
- `flipped_N`: 1 if the verdict flipped within N queries, counting the first verdict. In the verdict-trained file it is the share of draws that flipped.

Left out: URLs, HTML, hashes, original page and group identifiers, feature values, the changes tried and query histories.

Resampling groups with these random numbers gives intervals that differ slightly from the published ones.

Source data: CompPhish, version 4, R. Goenka, Mendeley Data, doi: 10.17632/fmbs4kp9wz.4, CC BY 4.0. These tables are derived from it and contain none of its records.
"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=Path, default=Path(".runs"))
    parser.add_argument("--manifests", type=Path, default=Path("data/manifests"))
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args(argv)
    _require(not args.output_dir.exists() and args.output_dir.resolve().is_relative_to((REPO_ROOT / ".runs").resolve()),
             "The output directory must be new and under the ignored .runs folder")

    def published(name: str) -> dict:
        return json.loads((args.manifests / f"{name}_aggregate.json").read_text(encoding="utf-8"))
    step07, step19, step20 = map(published, ("step07_offline_source_attacks", "step19_compphish_vector_studies",
                                             "step20_cue_aware_vector"))
    tables = {
        "source": source_table(read_rows(args.runs / "step07-attacks-final/attack_traces.jsonl",
                                         step07["attack_traces_sha256"]), step07),
        "matched": matched_table(read_rows(args.runs / "step19-vector-studies/traces.jsonl",
                                           step19["private_traces_sha256"]), step19),
        "trained": trained_table(
            read_rows(args.runs / "step20-cue-aware-vector/private_pages.jsonl", step20["private_pages_sha256"]),
            read_rows(args.runs / "step20-cue-aware-vector/private_orders.jsonl", step20["private_orders_sha256"]),
            step20)}
    for rows in tables.values():
        check_reduced(rows)
    args.output_dir.mkdir(parents=True)
    for name, rows in tables.items():
        with (args.output_dir / FILES[name]).open("x", encoding="utf-8", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)
    (args.output_dir / "README.md").write_text(README, encoding="utf-8")
    report = {"rows": {name: len(rows) for name, rows in tables.items()},
              "unique_patterns": {name: unique_patterns(rows) for name, rows in tables.items()}, "contrasts": {}}
    for model in DETECTORS:
        report["contrasts"][model] = {
            "M_minus_S": difference(tables["matched"], "M", "S", 5, 0.975, study="first_available", matched=1, detector=model),
            "M_minus_R": difference(tables["matched"], "M", "R", 5, 0.975, study="random_distinct", matched=1, detector=model),
            "trained_cue_gain": difference(tables["trained"], "trained-one-cue", "trained-none", 5, 0.975, detector=model),
            "untrained_cue_gain": difference(tables["trained"], "untrained-cue", "untrained-none", 5, 0.975, detector=model)}
    for model in (*DETECTORS, "url_char_numeric"):
        report["contrasts"].setdefault(model, {})["source_M_minus_T"] = difference(
            tables["source"], "M", "T", 5, 0.95, detector=model)
    print(json.dumps(report, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
