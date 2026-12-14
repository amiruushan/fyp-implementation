"""Strict configuration loading for reproducible pipeline stages."""

from __future__ import annotations

import json
from pathlib import Path


class ConfigError(ValueError):
    """A stage configuration violates its declared schema."""


PARTITIONS = frozenset({"train", "development", "test"})
RECORD_KEYS = frozenset({"id", "group", "partition", "label", "text"})


def load_smoke_config(path: Path) -> dict:
    try:
        config = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigError(f"Cannot read smoke config: {exc}") from exc

    if not isinstance(config, dict) or set(config) != {"schema_version", "dataset_kind", "seed", "records"}:
        raise ConfigError("Smoke config must contain exactly schema_version, dataset_kind, seed, and records")
    if type(config["schema_version"]) is not int or config["schema_version"] != 1:
        raise ConfigError("Unsupported smoke schema_version")
    if config["dataset_kind"] != "synthetic_inert_smoke":
        raise ConfigError("Smoke stage accepts synthetic_inert_smoke data only")
    if type(config["seed"]) is not int or config["seed"] < 0:
        raise ConfigError("seed must be a nonnegative integer")

    records = config["records"]
    if not isinstance(records, list) or not records:
        raise ConfigError("records must be a nonempty list")
    seen_ids: set[str] = set()
    group_partitions: dict[str, str] = {}
    for index, record in enumerate(records):
        if not isinstance(record, dict) or set(record) != RECORD_KEYS:
            raise ConfigError(f"Record {index} must contain exactly {sorted(RECORD_KEYS)}")
        if any(not isinstance(record[key], str) or not record[key] for key in ("id", "group", "text")):
            raise ConfigError(f"Record {index} has a missing or invalid text identifier")
        if not isinstance(record["partition"], str) or record["partition"] not in PARTITIONS:
            raise ConfigError(f"Record {index} has an invalid partition")
        if type(record["label"]) is not int or record["label"] not in (0, 1):
            raise ConfigError(f"Record {index} label must be 0 or 1")
        if record["id"] in seen_ids:
            raise ConfigError(f"Duplicate record id: {record['id']}")
        seen_ids.add(record["id"])
        prior = group_partitions.setdefault(record["group"], record["partition"])
        if prior != record["partition"]:
            raise ConfigError(f"Group {record['group']} crosses partitions")
    if set(group_partitions.values()) != PARTITIONS:
        raise ConfigError("Smoke config must exercise train, development, and test partitions")
    return config
