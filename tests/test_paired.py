import unittest

from src.mitm_ids.metrics import paired


class Paired(unittest.TestCase):
    def test_common_and_exclusive(self):
        out = paired(enumerate([0]*7 + [1]), enumerate([0, 0, 1, 1, 0, None, None, 1]),
                     enumerate([0, 1, 0, 1, None, 1, None, 0]))
        normal = out["classes"][0]
        self.assertEqual([normal[k] for k in ("common", "rule_only", "model_only", "neither")],
                         [4, 1, 1, 1])
        self.assertEqual([normal[k] for k in ("both_match", "rule_match", "model_match", "neither_match")],
                         [1, 1, 1, 1])
        self.assertEqual((normal["rule_only_rate"], normal["model_only_rate"]), (1, 0))
        self.assertEqual(normal["coverage"], 4/7)
        self.assertTrue(out["both_classes"])
        self.assertEqual(out["classes"][1]["rule_match"], 1)

    def test_no_denominator(self):
        out = paired(enumerate([None, -1, 0]), enumerate([0, 0, None]), enumerate([0, 1, 0]))
        self.assertEqual((out["unknown"], out["transition"]), (1, 1))
        self.assertFalse(out["both_classes"])
        self.assertIsNone(out["classes"][1]["coverage"])
        self.assertIsNone(out["classes"][0]["rule_common_rate"])

    def test_join_by_key_only(self):
        pairs = [("a", 0), ("b", 1)]
        self.assertEqual(paired(pairs, pairs, pairs), paired(pairs, pairs[::-1], pairs))
        for invalid in (pairs[:-1], pairs * 2, [("a", -1), ("b", 1)]):
            with self.assertRaises(ValueError):
                paired(pairs, invalid, pairs)

