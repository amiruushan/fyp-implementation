"""Development pilot keeps paired rows together and denies held-out access."""

import json
import tempfile
import unittest
from pathlib import Path

from compphish_impl.pilot_gate import PilotError, _cluster_interval, _config


class PilotGateTests(unittest.TestCase):
    def test_group_bootstrap_preserves_constant_paired_effect(self):
        rows = [
            {"group": "a", "arms": {5: {"M": {"success": True}, "V": {"success": False}}}},
            {"group": "a", "arms": {5: {"M": {"success": True}, "V": {"success": False}}}},
            {"group": "b", "arms": {5: {"M": {"success": True}, "V": {"success": False}}}},
        ]
        result = _cluster_interval(rows, [5], 1000, 7)["5"]
        self.assertEqual(result["group_count"], 2)
        self.assertEqual(result["cluster_bootstrap_95_points"], [100.0, 100.0])

    def test_config_rejects_final_access_even_if_other_fields_match(self):
        source = Path(__file__).resolve().parents[1] / "configs" / "step08_pilot_gate_v1.json"
        config = json.loads(source.read_text())
        config["final_access_allowed"] = True
        with tempfile.TemporaryDirectory() as directory:
            altered = Path(directory) / "altered.json"
            altered.write_text(json.dumps(config))
            with self.assertRaises(PilotError):
                _config(altered)


if __name__ == "__main__":
    unittest.main()
