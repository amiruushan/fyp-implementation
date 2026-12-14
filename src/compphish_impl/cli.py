"""Command-line entry point for offline research stages."""

from __future__ import annotations

import argparse
import json
import sys
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .config import ConfigError, load_smoke_config
from .provenance import environment, revision, sha256_file


REPO_ROOT = Path(__file__).resolve().parents[2]


def _write_json(path: Path, value: dict) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def run_smoke(config_path: Path, output_dir: Path) -> dict:
    config = load_smoke_config(config_path)
    if output_dir.exists() and any(output_dir.iterdir()):
        raise ValueError(f"Output directory is not empty: {output_dir}")
    for name in ("raw", "intermediate", "results", "logs"):
        (output_dir / name).mkdir(parents=True, exist_ok=True)

    records_path = output_dir / "intermediate" / "synthetic_records.jsonl"
    with records_path.open("x", encoding="utf-8") as stream:
        for record in config["records"]:
            stream.write(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")

    counts = Counter(record["partition"] for record in config["records"])
    labels = Counter(str(record["label"]) for record in config["records"])
    summary = {
        "dataset_kind": config["dataset_kind"],
        "record_count": len(config["records"]),
        "group_count": len({record["group"] for record in config["records"]}),
        "partition_counts": dict(sorted(counts.items())),
        "label_counts": dict(sorted(labels.items())),
        "synthetic_records_sha256": sha256_file(records_path),
    }
    summary_path = output_dir / "results" / "smoke_summary.json"
    _write_json(summary_path, summary)

    manifest = {
        "schema_version": 1,
        "stage": "synthetic_smoke",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "package_version": __version__,
        "command": "smoke",
        "arguments": {"config": str(config_path.resolve()), "output_dir": str(output_dir.resolve())},
        "seed": config["seed"],
        "code": revision(REPO_ROOT),
        "environment": environment(),
        "inputs": {"config_sha256": sha256_file(config_path)},
        "outputs": {
            "synthetic_records_sha256": summary["synthetic_records_sha256"],
            "summary_sha256": sha256_file(summary_path),
        },
    }
    manifest_path = output_dir / "results" / "run_manifest.json"
    _write_json(manifest_path, manifest)
    event = {
        "event": "synthetic_smoke_completed",
        "created_utc": manifest["created_utc"],
        "record_count": summary["record_count"],
        "manifest_sha256": sha256_file(manifest_path),
    }
    (output_dir / "logs" / "events.jsonl").write_text(json.dumps(event, sort_keys=True) + "\n", encoding="utf-8")
    return {"summary": str(summary_path), "manifest": str(manifest_path), "record_count": summary["record_count"]}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="compphish-fyp")
    parser.add_argument("--version", action="version", version=__version__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    smoke = subparsers.add_parser("smoke", help="Run an inert synthetic provenance check")
    smoke.add_argument("--config", type=Path, required=True)
    smoke.add_argument("--output-dir", type=Path, required=True)
    audit = subparsers.add_parser("audit-data", help="Audit local CompPhish v4 sources and frozen group manifests")
    audit.add_argument("--config", type=Path, required=True)
    audit.add_argument("--raw-dir", type=Path, required=True)
    audit.add_argument("--poc-manifest-dir", type=Path, required=True)
    audit.add_argument("--output-dir", type=Path, required=True)
    features = subparsers.add_parser("audit-features", help="Recompute frozen source features and probe inert development edits")
    features.add_argument("--config", type=Path, required=True)
    features.add_argument("--raw-dir", type=Path, required=True)
    features.add_argument("--poc-manifest-dir", type=Path, required=True)
    features.add_argument("--poc-matrix", type=Path, required=True)
    features.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "smoke":
            result = run_smoke(args.config, args.output_dir)
        elif args.command == "audit-data":
            from .data_audit import AuditError, audit_data

            if args.output_dir.exists() and any(args.output_dir.iterdir()):
                raise AuditError(f"Output directory is not empty: {args.output_dir}")
            summary = audit_data(args.config, args.raw_dir, args.poc_manifest_dir)
            args.output_dir.mkdir(parents=True, exist_ok=True)
            result_path = args.output_dir / "aggregate.json"
            _write_json(result_path, summary)
            manifest = {
                "schema_version": 1,
                "stage": "compphish_v4_data_audit",
                "created_utc": datetime.now(timezone.utc).isoformat(),
                "package_version": __version__,
                "code": revision(REPO_ROOT),
                "environment": environment(),
                "input_hashes": {"config": sha256_file(args.config), **summary["source_manifest_sha256"]},
                "aggregate_sha256": sha256_file(result_path),
                "source_locations": {"raw_dir": str(args.raw_dir.resolve()), "poc_manifest_dir": str(args.poc_manifest_dir.resolve())},
            }
            manifest_path = args.output_dir / "run_manifest.json"
            _write_json(manifest_path, manifest)
            result = {"aggregate": str(result_path), "manifest": str(manifest_path), "audit_passed": summary["audit_passed"]}
            if not summary["audit_passed"]:
                print(json.dumps(result, sort_keys=True), file=sys.stderr)
                return 2
        else:
            from .feature_edit_audit import FeatureAuditError, audit_features_and_edits

            if args.output_dir.exists() and any(args.output_dir.iterdir()):
                raise FeatureAuditError(f"Output directory is not empty: {args.output_dir}")
            summary = audit_features_and_edits(args.config, args.raw_dir, args.poc_manifest_dir, args.poc_matrix)
            args.output_dir.mkdir(parents=True, exist_ok=True)
            result_path = args.output_dir / "aggregate.json"
            _write_json(result_path, summary)
            manifest = {
                "schema_version": 1,
                "stage": "compphish_v4_feature_edit_audit",
                "created_utc": datetime.now(timezone.utc).isoformat(),
                "package_version": __version__,
                "code": revision(REPO_ROOT),
                "environment": environment(),
                "input_hashes": {"config": sha256_file(args.config), **summary["source_sha256"], **summary["poc_input_sha256"]},
                "aggregate_sha256": sha256_file(result_path),
                "source_locations": {"raw_dir": str(args.raw_dir.resolve()), "poc_manifest_dir": str(args.poc_manifest_dir.resolve()),
                                     "poc_matrix": str(args.poc_matrix.resolve())},
            }
            manifest_path = args.output_dir / "run_manifest.json"
            _write_json(manifest_path, manifest)
            result = {"aggregate": str(result_path), "manifest": str(manifest_path), "audit_passed": summary["audit_passed"]}
            if not summary["audit_passed"]:
                print(json.dumps(result, sort_keys=True), file=sys.stderr)
                return 2
    except (ConfigError, OSError, ValueError, KeyError, zipfile.BadZipFile) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0
