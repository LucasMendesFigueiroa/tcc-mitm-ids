from itertools import combinations
import unittest

from src.mitm_ids.agreement import histories, limits, summarize


class Agreement(unittest.TestCase):
    def test_oracle(self):
        self.assertEqual(limits(2, 3, 2, [("normal", True), ("cenario", False)]), (0, 1))
        row = summarize(2, 3, 2, 0, 1)
        self.assertEqual(row["coincidencias"], [0, 2])
        self.assertEqual(row["normais_corretas"], [0, 1])

    def test_exhaustive_assignments(self):
        for n in range(1, 8):
            for c in range(n + 1):
                for k in range(n + 1):
                    choices = [sum(i < k for i in s) for s in combinations(range(n), c)]
                    self.assertEqual(limits(n-c, c, k, []), (min(choices), max(choices)))

    def test_causal_and_ties(self):
        rows = [(0, "0"), (1, "1"), (1, "1"), (2, ""), (5, "1"), (5, "1"), (6, "1")]
        out = histories(rows, "dns")
        self.assertEqual(out[1], (1, 0))
        self.assertEqual(out[5], (1, 2))
        self.assertEqual(out[6], (0, 4))
        self.assertEqual(out[5], histories(rows[:5], "dns")[5])
        self.assertEqual(histories([(1, "1"), (5, "2")], "arp")[5], (1, 0))

    def test_absent_class_and_invalid(self):
        self.assertIsNone(summarize(0, 5, 5, 5, 5)["media_classes"])
        for bad in [[("normal", True)]*3, [("cenario", True)]*3, [("other", True)]]:
            with self.assertRaises(ValueError):
                limits(2, 3, 2, bad)
        with self.assertRaises(ValueError):
            histories([(2, "0"), (1, "1")], "dns")
