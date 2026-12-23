"""Command-line entry point for offline research stages."""

from __future__ import annotations

import argparse
import json
import sys
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter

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
    train = subparsers.add_parser("train-detectors", help="Train reference and URL-character models on train/development only")
    train.add_argument("--config", type=Path, required=True)
    train.add_argument("--poc-matrix", type=Path, required=True)
    train.add_argument("--poc-registry", type=Path, required=True)
    train.add_argument("--poc-protocol-v2", type=Path, required=True)
    train.add_argument("--poc-model-dir", type=Path, required=True)
    train.add_argument("--raw-dir", type=Path, required=True)
    train.add_argument("--step04-aggregate", type=Path, required=True)
    train.add_argument("--output-dir", type=Path, required=True)
    cues = subparsers.add_parser("audit-cues", help="Audit factual development cues and paired verdict-only arm plans")
    cues.add_argument("--config", type=Path, required=True)
    cues.add_argument("--poc-matrix", type=Path, required=True)
    cues.add_argument("--poc-registry", type=Path, required=True)
    cues.add_argument("--step05-aggregate", type=Path, required=True)
    cues.add_argument("--model-dir", type=Path, required=True)
    cues.add_argument("--raw-dir", type=Path, required=True)
    cues.add_argument("--output-dir", type=Path, required=True)
    vectors = subparsers.add_parser("run-vector-studies", help="Rerun the two CompPhish matched cue studies on feature vectors")
    vectors.add_argument("--config", type=Path, required=True)
    vectors.add_argument("--matrix", type=Path, required=True)
    vectors.add_argument("--registry", type=Path, required=True)
    vectors.add_argument("--newer-split", type=Path, required=True)
    vectors.add_argument("--step05-aggregate", type=Path, required=True)
    vectors.add_argument("--step05-model-dir", type=Path, required=True)
    vectors.add_argument("--output-dir", type=Path, required=True)
    attacks = subparsers.add_parser("run-dev-attacks", help="Fit train binary prior and run offline source-edit attacks on development")
    attacks.add_argument("--config", type=Path, required=True)
    attacks.add_argument("--poc-matrix", type=Path, required=True)
    attacks.add_argument("--poc-registry", type=Path, required=True)
    attacks.add_argument("--step05-aggregate", type=Path, required=True)
    attacks.add_argument("--step06-aggregate", type=Path, required=True)
    attacks.add_argument("--step06-plans", type=Path, required=True)
    attacks.add_argument("--model-dir", type=Path, required=True)
    attacks.add_argument("--raw-dir", type=Path, required=True)
    attacks.add_argument("--output-dir", type=Path, required=True)
    verify_attacks = subparsers.add_parser("verify-dev-attacks", help="Independently check Step 7 local trace arithmetic and pairing")
    verify_attacks.add_argument("--aggregate", type=Path, required=True)
    verify_attacks.add_argument("--traces", type=Path, required=True)
    pilot = subparsers.add_parser("pilot-gate", help="Analyze Step 7 development curves and decide prospective evaluation gates")
    pilot.add_argument("--config", type=Path, required=True)
    pilot.add_argument("--step03-aggregate", type=Path, required=True)
    pilot.add_argument("--step06-aggregate", type=Path, required=True)
    pilot.add_argument("--step07-aggregate", type=Path, required=True)
    pilot.add_argument("--step07-traces", type=Path, required=True)
    pilot.add_argument("--step07-config", type=Path, required=True)
    pilot.add_argument("--poc-matrix", type=Path, required=True)
    pilot.add_argument("--poc-registry", type=Path, required=True)
    pilot.add_argument("--step05-aggregate", type=Path, required=True)
    pilot.add_argument("--step06-plans", type=Path, required=True)
    pilot.add_argument("--model-dir", type=Path, required=True)
    pilot.add_argument("--raw-dir", type=Path, required=True)
    pilot.add_argument("--output-dir", type=Path, required=True)
    intake = subparsers.add_parser("audit-cohort-snippet", help="Audit a hashed external URL/HTML archive snippet without scoring models")
    intake.add_argument("--archive", type=Path, required=True)
    intake.add_argument("--published-sha256", type=Path, required=True)
    intake.add_argument("--output-dir", type=Path, required=True)
    phish360 = subparsers.add_parser("audit-phish360", help="Audit hashed public Phish360 Parquet schema and CompPhish overlap without model scoring")
    phish360.add_argument("--config", type=Path, required=True)
    phish360.add_argument("--legit", type=Path, required=True)
    phish360.add_argument("--phish", type=Path, required=True)
    phish360.add_argument("--poc-matrix", type=Path, required=True)
    phish360.add_argument("--output-dir", type=Path, required=True)
    cohort = subparsers.add_parser("build-phish360-cohort", help="Freeze Phish360 group exclusions and split without detector outcomes")
    cohort.add_argument("--config", type=Path, required=True)
    cohort.add_argument("--intake-config", type=Path, required=True)
    cohort.add_argument("--legit", type=Path, required=True)
    cohort.add_argument("--phish", type=Path, required=True)
    cohort.add_argument("--poc-matrix", type=Path, required=True)
    cohort.add_argument("--poc-html-zip", type=Path, required=True)
    cohort.add_argument("--output-dir", type=Path, required=True)
    dev_pilot = subparsers.add_parser("audit-phish360-development", help="Check train/development shortcuts and inert edit feasibility without model scoring")
    dev_pilot.add_argument("--config", type=Path, required=True)
    dev_pilot.add_argument("--intake-config", type=Path, required=True)
    dev_pilot.add_argument("--cohort-aggregate", type=Path, required=True)
    dev_pilot.add_argument("--membership", type=Path, required=True)
    dev_pilot.add_argument("--legit", type=Path, required=True)
    dev_pilot.add_argument("--phish", type=Path, required=True)
    dev_pilot.add_argument("--output-dir", type=Path, required=True)
    regroup = subparsers.add_parser("regroup-phish360", help="Rebuild data-only Phish360 groups with visible-text links")
    regroup.add_argument("--config", type=Path, required=True)
    regroup.add_argument("--intake-config", type=Path, required=True)
    regroup.add_argument("--previous-aggregate", type=Path, required=True)
    regroup.add_argument("--previous-membership", type=Path, required=True)
    regroup.add_argument("--legit", type=Path, required=True)
    regroup.add_argument("--phish", type=Path, required=True)
    regroup.add_argument("--output-dir", type=Path, required=True)
    phish_train = subparsers.add_parser("train-phish360-detectors", help="Fit source-derived Phish360 detectors on train/development only")
    phish_train.add_argument("--config", type=Path, required=True)
    phish_train.add_argument("--intake-config", type=Path, required=True)
    phish_train.add_argument("--cohort-aggregate", type=Path, required=True)
    phish_train.add_argument("--membership", type=Path, required=True)
    phish_train.add_argument("--poc-registry", type=Path, required=True)
    phish_train.add_argument("--legit", type=Path, required=True)
    phish_train.add_argument("--phish", type=Path, required=True)
    phish_train.add_argument("--output-dir", type=Path, required=True)
    phish_attacks = subparsers.add_parser("run-phish360-dev-attacks", help="Run matched offline Phish360 source edits on development only")
    phish_attacks.add_argument("--config", type=Path, required=True)
    phish_attacks.add_argument("--step14-aggregate", type=Path, required=True)
    phish_attacks.add_argument("--poc-registry", type=Path, required=True)
    phish_attacks.add_argument("--feature-cache", type=Path, required=True)
    phish_attacks.add_argument("--development-scores", type=Path, required=True)
    phish_attacks.add_argument("--model-dir", type=Path, required=True)
    phish_attacks.add_argument("--phish", type=Path, required=True)
    phish_attacks.add_argument("--output-dir", type=Path, required=True)
    bridge = subparsers.add_parser("run-phish360-representation-bridge", help="Compare matched development source and feature representations")
    bridge.add_argument("--config", type=Path, required=True)
    bridge.add_argument("--step15-config", type=Path, required=True)
    bridge.add_argument("--step14-aggregate", type=Path, required=True)
    bridge.add_argument("--step15-aggregate", type=Path, required=True)
    bridge.add_argument("--step15-traces", type=Path, required=True)
    bridge.add_argument("--poc-registry", type=Path, required=True)
    bridge.add_argument("--feature-cache", type=Path, required=True)
    bridge.add_argument("--development-scores", type=Path, required=True)
    bridge.add_argument("--model-dir", type=Path, required=True)
    bridge.add_argument("--phish", type=Path, required=True)
    bridge.add_argument("--output-dir", type=Path, required=True)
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
        elif args.command == "audit-features":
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
        elif args.command == "train-detectors":
            from .detector_training import train_detectors

            if args.output_dir.exists():
                raise ValueError(f"Output directory already exists: {args.output_dir}")
            started = perf_counter()
            summary = train_detectors(args.config, args.poc_matrix, args.poc_registry,
                                      args.step04_aggregate, args.poc_protocol_v2,
                                      args.poc_model_dir, args.raw_dir, args.output_dir)
            elapsed = perf_counter() - started
            result_path = args.output_dir / "aggregate.json"
            _write_json(result_path, summary)
            manifest = {
                "schema_version": 1,
                "stage": "compphish_v4_detector_training",
                "created_utc": datetime.now(timezone.utc).isoformat(),
                "package_version": __version__,
                "code": revision(REPO_ROOT),
                "environment": environment(),
                "elapsed_seconds": round(elapsed, 3),
                "input_sha256": summary["input_sha256"],
                "aggregate_sha256": sha256_file(result_path),
                "model_sha256": {name: details["model_sha256"] for name, details in summary["models"].items()},
                "source_locations": {"poc_matrix": str(args.poc_matrix.resolve()),
                                     "poc_registry": str(args.poc_registry.resolve()),
                                     "poc_protocol_v2": str(args.poc_protocol_v2.resolve()),
                                     "poc_model_dir": str(args.poc_model_dir.resolve()),
                                     "raw_dir": str(args.raw_dir.resolve())},
            }
            manifest_path = args.output_dir / "run_manifest.json"
            _write_json(manifest_path, manifest)
            result = {"aggregate": str(result_path), "manifest": str(manifest_path),
                      "reference_reproduced": True, "stronger_gate_passed": summary["stronger_gate_passed"]}
        elif args.command == "audit-cues":
            from .cue_audit import audit_cues

            if args.output_dir.exists():
                raise ValueError(f"Output directory already exists: {args.output_dir}")
            started = perf_counter()
            summary, plans = audit_cues(args.config, args.poc_matrix, args.poc_registry,
                                        args.step05_aggregate, args.model_dir, args.raw_dir)
            elapsed = perf_counter() - started
            args.output_dir.mkdir(parents=True, exist_ok=False)
            plans_path = args.output_dir / "paired_plans.jsonl"
            with plans_path.open("x", encoding="utf-8") as stream:
                for plan in plans:
                    stream.write(json.dumps(plan, sort_keys=True) + "\n")
            summary["paired_plans_sha256"] = sha256_file(plans_path)
            summary_path = args.output_dir / "aggregate.json"
            _write_json(summary_path, summary)
            manifest = {
                "schema_version": 1,
                "stage": "compphish_v4_cue_interface_audit",
                "created_utc": datetime.now(timezone.utc).isoformat(),
                "package_version": __version__,
                "code": revision(REPO_ROOT),
                "environment": environment(),
                "elapsed_seconds": round(elapsed, 3),
                "input_sha256": summary["input_sha256"],
                "aggregate_sha256": sha256_file(summary_path),
                "paired_plans_sha256": summary["paired_plans_sha256"],
                "source_locations": {"poc_matrix": str(args.poc_matrix.resolve()),
                                     "poc_registry": str(args.poc_registry.resolve()),
                                     "step05_aggregate": str(args.step05_aggregate.resolve()),
                                     "model_dir": str(args.model_dir.resolve()),
                                     "raw_dir": str(args.raw_dir.resolve())},
            }
            manifest_path = args.output_dir / "run_manifest.json"
            _write_json(manifest_path, manifest)
            result = {"aggregate": str(summary_path), "manifest": str(manifest_path),
                      "paired_plans": str(plans_path), "rows": len(plans)}
        elif args.command == "run-vector-studies":
            import joblib

            from .vector_studies import load_config, run_vector_studies
            from .vector_study_verification import verify_vector_studies

            if args.output_dir.exists():
                raise ValueError(f"Output directory already exists: {args.output_dir}")
            code = revision(REPO_ROOT)
            if code["commit"] is None or code["dirty"] is not False:
                raise ValueError("Commit the protocol and code before running the vector studies")
            started = perf_counter()
            summary, traces, models = run_vector_studies(
                args.config, args.matrix, args.registry, args.newer_split,
                args.step05_aggregate, args.step05_model_dir)
            elapsed = perf_counter() - started
            args.output_dir.mkdir(parents=True, exist_ok=False)
            traces_path = args.output_dir / "traces.jsonl"
            with traces_path.open("x", encoding="utf-8") as stream:
                for trace in traces:
                    stream.write(json.dumps(trace, sort_keys=True) + "\n")
            model_hashes = {}
            for name, model in models.items():
                model_path = args.output_dir / f"newer_split_{name}.joblib"
                joblib.dump(model, model_path)
                model_hashes[name] = sha256_file(model_path)
            summary["private_traces_sha256"] = sha256_file(traces_path)
            summary["refitted_model_sha256"] = model_hashes
            # Verify what was written to disk, not the objects still in memory.
            with traces_path.open(encoding="utf-8") as stream:
                saved = [json.loads(line) for line in stream]
            summary["verification"] = verify_vector_studies(load_config(args.config), summary, saved)
            summary_path = args.output_dir / "aggregate.json"
            _write_json(summary_path, summary)
            manifest = {
                "schema_version": 1,
                "stage": "compphish_v4_vector_studies",
                "created_utc": datetime.now(timezone.utc).isoformat(),
                "package_version": __version__,
                "code": code,
                "environment": environment(),
                "elapsed_seconds": round(elapsed, 3),
                "input_sha256": summary["input_sha256"],
                "aggregate_sha256": sha256_file(summary_path),
                "private_traces_sha256": summary["private_traces_sha256"],
                "source_locations": {"matrix": str(args.matrix.resolve()),
                                     "registry": str(args.registry.resolve()),
                                     "newer_split": str(args.newer_split.resolve()),
                                     "step05_aggregate": str(args.step05_aggregate.resolve()),
                                     "step05_model_dir": str(args.step05_model_dir.resolve())},
            }
            manifest_path = args.output_dir / "run_manifest.json"
            _write_json(manifest_path, manifest)
            result = {"aggregate": str(summary_path), "manifest": str(manifest_path),
                      "private_traces": str(traces_path), "rows": len(traces)}
        elif args.command == "run-dev-attacks":
            from .attack_development import run_development

            if args.output_dir.exists():
                raise ValueError(f"Output directory already exists: {args.output_dir}")
            started = perf_counter()
            summary, traces = run_development(
                args.config, args.poc_matrix, args.poc_registry,
                args.step05_aggregate, args.step06_aggregate, args.step06_plans,
                args.model_dir, args.raw_dir,
            )
            elapsed = perf_counter() - started
            args.output_dir.mkdir(parents=True, exist_ok=False)
            traces_path = args.output_dir / "attack_traces.jsonl"
            with traces_path.open("x", encoding="utf-8") as stream:
                for trace in traces:
                    stream.write(json.dumps(trace, sort_keys=True) + "\n")
            summary["attack_traces_sha256"] = sha256_file(traces_path)
            summary_path = args.output_dir / "aggregate.json"
            _write_json(summary_path, summary)
            manifest = {
                "schema_version": 1,
                "stage": "compphish_v4_offline_source_edit_development_attacks",
                "created_utc": datetime.now(timezone.utc).isoformat(),
                "package_version": __version__,
                "code": revision(REPO_ROOT),
                "environment": environment(),
                "elapsed_seconds": round(elapsed, 3),
                "input_sha256": summary["input_sha256"],
                "aggregate_sha256": sha256_file(summary_path),
                "attack_traces_sha256": summary["attack_traces_sha256"],
                "source_locations": {"poc_matrix": str(args.poc_matrix.resolve()),
                                     "poc_registry": str(args.poc_registry.resolve()),
                                     "step05_aggregate": str(args.step05_aggregate.resolve()),
                                     "step06_aggregate": str(args.step06_aggregate.resolve()),
                                     "step06_plans": str(args.step06_plans.resolve()),
                                     "model_dir": str(args.model_dir.resolve()),
                                     "raw_dir": str(args.raw_dir.resolve())},
            }
            manifest_path = args.output_dir / "run_manifest.json"
            _write_json(manifest_path, manifest)
            result = {"aggregate": str(summary_path), "manifest": str(manifest_path),
                      "attack_traces": str(traces_path), "rows": len(traces)}
        elif args.command == "verify-dev-attacks":
            from .attack_verification import verify_attack_traces

            aggregate = json.loads(args.aggregate.read_text(encoding="utf-8"))
            traces = [json.loads(line) for line in args.traces.open(encoding="utf-8")]
            if sha256_file(args.traces) != aggregate["attack_traces_sha256"]:
                raise ValueError("Attack trace file hash differs from aggregate")
            result = verify_attack_traces(aggregate, traces)
        elif args.command == "pilot-gate":
            from .pilot_gate import analyze_pilot

            if args.output_dir.exists():
                raise ValueError(f"Output directory already exists: {args.output_dir}")
            started = perf_counter()
            summary = analyze_pilot(args.config, args.step03_aggregate, args.step06_aggregate,
                                    args.step07_aggregate, args.step07_traces,
                                    args.step07_config, args.poc_matrix, args.poc_registry,
                                    args.step05_aggregate, args.step06_plans,
                                    args.model_dir, args.raw_dir)
            elapsed = perf_counter() - started
            args.output_dir.mkdir(parents=True, exist_ok=False)
            summary_path = args.output_dir / "aggregate.json"
            _write_json(summary_path, summary)
            manifest = {
                "schema_version": 1,
                "stage": "compphish_v4_development_pilot_and_confirmation_gate",
                "created_utc": datetime.now(timezone.utc).isoformat(),
                "package_version": __version__,
                "code": revision(REPO_ROOT),
                "environment": environment(),
                "elapsed_seconds": round(elapsed, 3),
                "input_sha256": summary["input_sha256"],
                "aggregate_sha256": sha256_file(summary_path),
                "source_locations": {"step03_aggregate": str(args.step03_aggregate.resolve()),
                                     "step06_aggregate": str(args.step06_aggregate.resolve()),
                                     "step07_aggregate": str(args.step07_aggregate.resolve()),
                                     "step07_traces": str(args.step07_traces.resolve()),
                                     "step07_config": str(args.step07_config.resolve()),
                                     "poc_matrix": str(args.poc_matrix.resolve()),
                                     "poc_registry": str(args.poc_registry.resolve()),
                                     "step05_aggregate": str(args.step05_aggregate.resolve()),
                                     "step06_plans": str(args.step06_plans.resolve()),
                                     "model_dir": str(args.model_dir.resolve()),
                                     "raw_dir": str(args.raw_dir.resolve())},
            }
            manifest_path = args.output_dir / "run_manifest.json"
            _write_json(manifest_path, manifest)
            result = {"aggregate": str(summary_path), "manifest": str(manifest_path),
                      "confirmation_freeze_status": summary["confirmation_freeze_status"]}
        elif args.command == "audit-phish360":
            from .phish360_intake import audit_phish360

            if args.output_dir.exists():
                raise ValueError(f"Output directory already exists: {args.output_dir}")
            started = perf_counter()
            summary = audit_phish360(args.config, args.legit, args.phish, args.poc_matrix)
            elapsed = perf_counter() - started
            args.output_dir.mkdir(parents=True, exist_ok=False)
            summary_path = args.output_dir / "aggregate.json"
            _write_json(summary_path, summary)
            manifest = {
                "schema_version": 1,
                "stage": "phish360_public_archive_schema_and_overlap_audit",
                "created_utc": datetime.now(timezone.utc).isoformat(),
                "package_version": __version__,
                "code": revision(REPO_ROOT),
                "environment": environment(),
                "elapsed_seconds": round(elapsed, 3),
                "input_sha256": summary["input_sha256"],
                "aggregate_sha256": sha256_file(summary_path),
                "source_locations": {"config": str(args.config.resolve()),
                                     "legit": str(args.legit.resolve()),
                                     "phish": str(args.phish.resolve()),
                                     "poc_matrix": str(args.poc_matrix.resolve())},
            }
            manifest_path = args.output_dir / "run_manifest.json"
            _write_json(manifest_path, manifest)
            result = {"aggregate": str(summary_path), "manifest": str(manifest_path),
                      "rows": sum(value["rows"] for value in summary["files"].values()),
                      "held_out_attack_outcomes_opened": False}
        elif args.command == "build-phish360-cohort":
            from .phish360_cohort import Phish360CohortError, build_phish360_cohort

            if args.output_dir.exists():
                raise Phish360CohortError(f"Output directory already exists: {args.output_dir}")
            safe_roots = ((REPO_ROOT / ".runs").resolve(), (REPO_ROOT / "data/private").resolve())
            if not any(args.output_dir.resolve().is_relative_to(root) for root in safe_roots):
                raise Phish360CohortError("Cohort output must be under ignored .runs or data/private")
            started = perf_counter()
            summary, membership = build_phish360_cohort(
                args.config, args.intake_config, args.legit, args.phish,
                args.poc_matrix, args.poc_html_zip)
            elapsed = perf_counter() - started
            args.output_dir.mkdir(parents=True, exist_ok=False)
            membership_path = args.output_dir / "private_membership.jsonl"
            with membership_path.open("x", encoding="utf-8") as stream:
                for row in membership:
                    stream.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
            summary["private_membership_sha256"] = sha256_file(membership_path)
            summary_path = args.output_dir / "aggregate.json"
            _write_json(summary_path, summary)
            manifest = {
                "schema_version": 1,
                "stage": "phish360_grouped_cohort_split",
                "created_utc": datetime.now(timezone.utc).isoformat(),
                "package_version": __version__,
                "code": revision(REPO_ROOT),
                "environment": environment(),
                "elapsed_seconds": round(elapsed, 3),
                "input_sha256": summary["input_sha256"],
                "aggregate_sha256": sha256_file(summary_path),
                "private_membership_sha256": summary["private_membership_sha256"],
            }
            manifest_path = args.output_dir / "run_manifest.json"
            _write_json(manifest_path, manifest)
            result = {"aggregate": str(summary_path), "manifest": str(manifest_path),
                      "private_membership": str(membership_path),
                      "held_out_attack_outcomes_opened": False}
        elif args.command == "run-phish360-dev-attacks":
            from .phish360_dev_attacks import run_phish360_development_attacks, Phish360AttackError

            if args.output_dir.exists():
                raise Phish360AttackError(f"Output directory already exists: {args.output_dir}")
            safe_roots = ((REPO_ROOT / ".runs").resolve(), (REPO_ROOT / "data/private").resolve())
            if not any(args.output_dir.resolve().is_relative_to(root) for root in safe_roots):
                raise Phish360AttackError("Attack traces must be under ignored .runs or data/private")
            started = perf_counter()
            summary, traces = run_phish360_development_attacks(
                args.config, args.step14_aggregate, args.poc_registry,
                args.feature_cache, args.development_scores, args.model_dir, args.phish)
            elapsed = perf_counter() - started
            args.output_dir.mkdir(parents=True, exist_ok=False)
            trace_path = args.output_dir / "private_attack_traces.jsonl"
            with trace_path.open("x", encoding="utf-8") as stream:
                for row in traces:
                    stream.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
            summary["private_attack_traces_sha256"] = sha256_file(trace_path)
            summary_path = args.output_dir / "aggregate.json"
            _write_json(summary_path, summary)
            manifest = {"schema_version": 1, "stage": "phish360_development_source_attacks",
                        "created_utc": datetime.now(timezone.utc).isoformat(),
                        "package_version": __version__, "code": revision(REPO_ROOT),
                        "environment": environment(), "elapsed_seconds": round(elapsed, 3),
                        "input_sha256": summary["input_sha256"],
                        "aggregate_sha256": sha256_file(summary_path),
                        "private_attack_traces_sha256": summary["private_attack_traces_sha256"]}
            manifest_path = args.output_dir / "run_manifest.json"
            _write_json(manifest_path, manifest)
            result = {"aggregate": str(summary_path), "manifest": str(manifest_path),
                      "private_attack_traces": str(trace_path),
                      "primary_development_gate_passed": summary["primary_development_gate_passed"],
                      "held_out_rows_scored": 0}
        elif args.command == "run-phish360-representation-bridge":
            from .phish360_representation_bridge import run_bridge, RepresentationBridgeError

            if args.output_dir.exists():
                raise RepresentationBridgeError(f"Output directory already exists: {args.output_dir}")
            safe_roots = ((REPO_ROOT / ".runs").resolve(), (REPO_ROOT / "data/private").resolve())
            if not any(args.output_dir.resolve().is_relative_to(root) for root in safe_roots):
                raise RepresentationBridgeError("Private bridge traces must be under ignored .runs or data/private")
            started = perf_counter()
            summary, traces = run_bridge(args.config, args.step15_config,
                args.step14_aggregate, args.step15_aggregate, args.step15_traces,
                args.poc_registry, args.feature_cache, args.development_scores,
                args.model_dir, args.phish)
            elapsed = perf_counter() - started
            args.output_dir.mkdir(parents=True, exist_ok=False)
            trace_path = args.output_dir / "private_bridge_traces.jsonl"
            with trace_path.open("x", encoding="utf-8") as stream:
                for row in traces:
                    stream.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
            summary["private_bridge_traces_sha256"] = sha256_file(trace_path)
            summary_path = args.output_dir / "aggregate.json"
            _write_json(summary_path, summary)
            manifest = {"schema_version": 1, "stage": "phish360_development_representation_bridge",
                        "created_utc": datetime.now(timezone.utc).isoformat(),
                        "package_version": __version__, "code": revision(REPO_ROOT),
                        "environment": environment(), "elapsed_seconds": round(elapsed, 3),
                        "input_sha256": summary["input_sha256"],
                        "aggregate_sha256": sha256_file(summary_path),
                        "private_bridge_traces_sha256": summary["private_bridge_traces_sha256"]}
            manifest_path = args.output_dir / "run_manifest.json"
            _write_json(manifest_path, manifest)
            result = {"aggregate": str(summary_path), "manifest": str(manifest_path),
                      "private_bridge_traces": str(trace_path),
                      "held_out_rows_scored": 0}
        elif args.command == "train-phish360-detectors":
            from .phish360_training import train_phish360_detectors, Phish360TrainingError

            if args.output_dir.exists():
                raise Phish360TrainingError(f"Output directory already exists: {args.output_dir}")
            safe_roots = ((REPO_ROOT / ".runs").resolve(), (REPO_ROOT / "data/private").resolve())
            if not any(args.output_dir.resolve().is_relative_to(root) for root in safe_roots):
                raise Phish360TrainingError("Model and row-level output must be under ignored .runs or data/private")
            started = perf_counter()
            summary = train_phish360_detectors(args.config, args.intake_config,
                args.cohort_aggregate, args.membership, args.poc_registry,
                args.legit, args.phish, args.output_dir)
            elapsed = perf_counter() - started
            summary_path = args.output_dir / "aggregate.json"
            _write_json(summary_path, summary)
            manifest = {"schema_version": 1, "stage": "phish360_train_development_detectors",
                        "created_utc": datetime.now(timezone.utc).isoformat(),
                        "package_version": __version__, "code": revision(REPO_ROOT),
                        "environment": environment(), "elapsed_seconds": round(elapsed, 3),
                        "input_sha256": summary["input_sha256"],
                        "model_sha256": {name: detail["model_sha256"] for name, detail in summary["models"].items()},
                        "aggregate_sha256": sha256_file(summary_path)}
            manifest_path = args.output_dir / "run_manifest.json"
            _write_json(manifest_path, manifest)
            result = {"aggregate": str(summary_path), "manifest": str(manifest_path),
                      "detector_development_gate_passed": summary["detector_development_gate_passed"],
                      "held_out_rows_scored": 0}
        elif args.command == "regroup-phish360":
            from .phish360_regroup import build_phish360_regroup, Phish360RegroupError

            if args.output_dir.exists():
                raise Phish360RegroupError(f"Output directory already exists: {args.output_dir}")
            safe_roots = ((REPO_ROOT / ".runs").resolve(), (REPO_ROOT / "data/private").resolve())
            if not any(args.output_dir.resolve().is_relative_to(root) for root in safe_roots):
                raise Phish360RegroupError("Row membership output must be under ignored .runs or data/private")
            started = perf_counter()
            summary, membership = build_phish360_regroup(
                args.config, args.intake_config, args.previous_aggregate,
                args.previous_membership, args.legit, args.phish)
            elapsed = perf_counter() - started
            args.output_dir.mkdir(parents=True, exist_ok=False)
            membership_path = args.output_dir / "private_membership.jsonl"
            with membership_path.open("x", encoding="utf-8") as stream:
                for row in membership:
                    stream.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
            summary["private_membership_sha256"] = sha256_file(membership_path)
            summary_path = args.output_dir / "aggregate.json"
            _write_json(summary_path, summary)
            manifest = {"schema_version": 2, "stage": "phish360_content_regroup",
                        "created_utc": datetime.now(timezone.utc).isoformat(),
                        "package_version": __version__, "code": revision(REPO_ROOT),
                        "environment": environment(), "elapsed_seconds": round(elapsed, 3),
                        "input_sha256": summary["input_sha256"],
                        "aggregate_sha256": sha256_file(summary_path),
                        "private_membership_sha256": summary["private_membership_sha256"]}
            manifest_path = args.output_dir / "run_manifest.json"
            _write_json(manifest_path, manifest)
            result = {"aggregate": str(summary_path), "manifest": str(manifest_path),
                      "private_membership": str(membership_path),
                      "held_out_attack_outcomes_opened": False}
        elif args.command == "audit-phish360-development":
            from .phish360_dev_pilot import audit_phish360_development

            if args.output_dir.exists():
                raise ValueError(f"Output directory already exists: {args.output_dir}")
            started = perf_counter()
            summary = audit_phish360_development(args.config, args.intake_config,
                args.cohort_aggregate, args.membership, args.legit, args.phish)
            elapsed = perf_counter() - started
            args.output_dir.mkdir(parents=True, exist_ok=False)
            summary_path = args.output_dir / "aggregate.json"
            _write_json(summary_path, summary)
            manifest = {
                "schema_version": 1,
                "stage": "phish360_train_development_quality_and_edit_pilot",
                "created_utc": datetime.now(timezone.utc).isoformat(),
                "package_version": __version__,
                "code": revision(REPO_ROOT),
                "environment": environment(),
                "elapsed_seconds": round(elapsed, 3),
                "input_sha256": summary["input_sha256"],
                "aggregate_sha256": sha256_file(summary_path),
            }
            manifest_path = args.output_dir / "run_manifest.json"
            _write_json(manifest_path, manifest)
            result = {"aggregate": str(summary_path), "manifest": str(manifest_path),
                      "held_out_rows_analyzed": 0, "detector_trained": False}
        elif args.command == "audit-cohort-snippet":
            from .cohort_intake import audit_lnu_snippet

            if args.output_dir.exists():
                raise ValueError(f"Output directory already exists: {args.output_dir}")
            started = perf_counter()
            summary = audit_lnu_snippet(args.archive, args.published_sha256)
            elapsed = perf_counter() - started
            args.output_dir.mkdir(parents=True, exist_ok=False)
            summary_path = args.output_dir / "aggregate.json"
            _write_json(summary_path, summary)
            manifest = {
                "schema_version": 1,
                "stage": "external_cohort_snippet_schema_audit",
                "created_utc": datetime.now(timezone.utc).isoformat(),
                "package_version": __version__,
                "code": revision(REPO_ROOT),
                "environment": environment(),
                "elapsed_seconds": round(elapsed, 3),
                "archive_sha256": summary["archive_sha256"],
                "aggregate_sha256": sha256_file(summary_path),
                "source_locations": {"archive": str(args.archive.resolve()),
                                     "published_sha256": str(args.published_sha256.resolve())},
            }
            manifest_path = args.output_dir / "run_manifest.json"
            _write_json(manifest_path, manifest)
            result = {"aggregate": str(summary_path), "manifest": str(manifest_path),
                      "records": summary["records"], "full_cohort_observed": False}
    except (ConfigError, OSError, ValueError, KeyError, zipfile.BadZipFile) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0
