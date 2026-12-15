"""Content regrouping links old partitions and propagates prior exclusion."""

import unittest

from compphish_impl.phish360_regroup import Phish360RegroupError, regroup_profiles


class Phish360RegroupTests(unittest.TestCase):
    def test_exact_and_similar_content_links_are_group_atomic(self):
        names = ["legit:0", "legit:1", "phish:0", "phish:1", "legit:2", "legit:3"]
        partitions = ["train", "development", "train", "development", "excluded", "held_out"]
        previous = [{"row_id": name, "label": name.split(":")[0], "group_id": f"old-{i}",
                     "partition": partitions[i], "exclusion_reason": "poc_overlap" if i == 4 else ""}
                    for i, name in enumerate(names)]
        sketches = [tuple(range(100, 130)), tuple(range(100, 130)),
                    tuple(range(200, 230)), tuple([*range(200, 229), 999]),
                    tuple(range(300, 330)), tuple(range(300, 330))]
        profiles = [{"row_id": name, "shingles": 30, "sketch": sketches[i],
                     "simhash": [0, 0, 0x1111111111111111, 0x1111111111111111,
                                 0x2222222222222222, 0x2222222222222222][i],
                     "text_sha256": ["text-a", "text-a", "text-c", "text-d", "text-e", "text-e"][i],
                     "truncated": False}
                    for i, name in enumerate(names)]
        config = {"split_seed": "fixed", "group_rule": "test", "claim_scope": "test",
                  "split_thresholds": {"train": .6, "development": .8},
                  "content_screen": {"minimum_shingles": 20, "max_bucket_rows": 100,
                                     "maximum_hamming_distance": 3, "minimum_sketch_jaccard": .9}}
        result, membership = regroup_profiles(previous, profiles, config)
        by_id = {row["row_id"]: row for row in membership}
        self.assertEqual(by_id["legit:0"]["group_id"], by_id["legit:1"]["group_id"])
        self.assertEqual(by_id["phish:0"]["group_id"], by_id["phish:1"]["group_id"])
        self.assertEqual(by_id["legit:2"]["group_id"], by_id["legit:3"]["group_id"])
        self.assertEqual(by_id["legit:2"]["partition"], "excluded")
        self.assertEqual(by_id["legit:3"]["partition"], "excluded")
        self.assertEqual(result["exact_visible_text_new_component_links"], 2)
        self.assertEqual(result["high_similarity_new_component_links"], 1)
        self.assertEqual(result["groups_total"], 3)
        self.assertEqual((result, membership), regroup_profiles(previous, profiles, config))
        with self.assertRaises(Phish360RegroupError):
            regroup_profiles(previous, profiles[:-1], config)


if __name__ == "__main__":
    unittest.main()
