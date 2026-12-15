"""Check Step 16 manuscript's Phish360 headline numbers against public manifests.

This checks arithmetic and required text, not the truth of the underlying data,
the unchanged PoC results, bibliography, ethics declarations, or PDF layout.
"""

from __future__ import annotations

import json
import math
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def read(name: str) -> dict:
    path = ROOT / "data" / "manifests" / f"{name}.json"
    return json.loads(path.read_text(encoding="utf-8"))


def main() -> None:
    membership = read("step13_phish360_regroup_aggregate")
    training = read("step14_phish360_detector_training_aggregate")
    attacks = read("step15_phish360_dev_attacks_aggregate")
    tex = (ROOT / "paper" / "manuscript.tex").read_text(encoding="utf-8")

    assert sum(membership["partition_rows"]["excluded"].values()) == 817
    assert sum(membership["partition_rows"]["held_out"].values()) == 2058
    assert training["train"]["rows"] == 6014
    assert training["development"]["rows"] == 1859
    assert training["train"]["groups"] == membership["partition_groups"]["train"] == 4991
    assert training["development"]["groups"] == membership["partition_groups"]["development"] == 1606
    assert membership["partition_groups"]["held_out"] == 1660
    assert training["held_out_rows_scored"] == training["held_out_rows_feature_extracted"] == 0
    assert training["forbidden_collection_metadata_used"] is False
    assert attacks["held_out_rows_scored"] == 0
    assert attacks["held_out_attack_outcomes_opened"] is False
    assert attacks["primary_development_gate_passed"] is False
    assert attacks["row_trace_count"] == 35610

    expected = {
        "logistic_regression": (256, 200, 250, 3010, 26, 26, 28, "256/200"),
        "gradient_boosting": (376, 307, 367, 3005, 124, 124, 127, "376/307"),
        "url_char_numeric": (555, 451, 521, 3009, 77, 76, 83, "555/451"),
    }
    for name, (starts, groups, covered, profile_queries, v5, m5, reachable, row_text) in expected.items():
        detector = training["models"][name]["development"]
        attack = attacks["models"][name]
        assert detector["true_positives"] == attack["starts"] == starts
        assert detector["detected_phishing_groups"] == attack["development_groups"] == groups
        assert detector["false_positives"] == 23
        assert attack["cue_coverage"]["M_with_cue"] == covered
        assert attack["train_profile_queries"] == profile_queries
        assert attack["arms"]["V"]["5"]["successes"] == v5
        assert attack["arms"]["M"]["5"]["successes"] == m5
        assert attack["reachable_any_candidate_successes"] == reachable
        paired = attack["paired_vs_V"]["M"]["5"]
        assert paired["arm_only"] - paired["v_only"] == m5 - v5
        assert sum(paired[key] for key in ("both_success", "arm_only", "v_only", "both_fail")) == starts
        assert math.isclose(attack["primary_M_minus_V"]["difference"], (m5 - v5) / starts)
        assert math.isclose(attack["reachable_headroom_over_V_at_five_queries"], (reachable - v5) / starts)
        assert row_text in tex
        assert f"{v5}/{starts}" in tex and f"{m5}/{starts}" in tex

    primary = attacks["models"]["url_char_numeric"]
    assert primary["paired_vs_V"]["M"]["5"]["arm_only"] == 0
    assert primary["paired_vs_V"]["M"]["5"]["v_only"] == 1
    assert primary["primary_gate_checks"] == {
        "M_cue_coverage": True,
        "detected_groups": True,
        "interval_precision": True,
        "reachable_headroom": False,
    }
    assert primary["random_100_seed_primary_success_rate"]["median"] == 77 / 555
    assert attacks["random_seed_count"] == 100
    assert "\\cite{phish360}" in tex and "\\bibitem{phish360}" in tex
    assert "No reserved Phish360 held-out attack outcome was opened" in tex
    print("Step 16 Phish360 headline arithmetic and manuscript literals: PASS")


if __name__ == "__main__":
    main()
