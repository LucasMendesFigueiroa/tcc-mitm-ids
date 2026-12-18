"""Synthetic checks for the single-session feasibility audit."""
import unittest
from itertools import combinations
from collections import Counter

from src.mitm_ids.temporal import bounds, block, peak


class Temporal(unittest.TestCase):
    def test_all_allocations(self):
        for total in range(8):
            for normal in range(total + 1):
                for keep in range(total + 1):
                    outcomes = [sum(i < keep for i in choice)
                                for choice in combinations(range(total), normal)]
                    self.assertEqual(bounds(normal, total - normal, keep),
                                     (min(outcomes), max(outcomes)))

    def test_inconsistent_marginals(self):
        for values in ((1, 1, 3), (-1, 2, 1), (0, 1, -1), (1, 2, 1.5)):
            with self.assertRaises(ValueError):
                bounds(*values)

    def test_exclusive_end_and_unknown(self):
        counts = {"a": Counter({2: 3, 3: 2, 5: 1}), "b": Counter({4: 1})}
        labels = {"a": (4, 2), "b": (0, 1)}
        row = block(counts, labels, 2, 5, 1)
        self.assertEqual((row["total"], row["retidas"], row["excluidas"]), (6, 3, 3))
        self.assertEqual(row["normal"], (0, 2))
        self.assertEqual(row["cenario"], (1, 3))
        self.assertEqual(row["segundos_com_resposta"], 2)
        self.assertEqual(row["suporte"], "indeterminado")
        self.assertEqual(block(counts, labels, 2, 6, 0)["suporte"], "ambas")
        self.assertEqual(block(counts, labels, 2, 5, 2)["suporte"], "ausente")
        self.assertEqual(block(counts, labels, 2, 5, 3)["retidas"], 0)

    def test_peak_excludes_old_edge(self):
        self.assertEqual(peak(Counter({0: 7, 59: 1, 60: 9})), 10)
        self.assertEqual(peak(Counter()), 0)

    def test_fixed_label_on_other_side_of_cut(self):
        counts = {"p": Counter({0: 4, 2: 2})}
        labels = {"p": (5, 1)}
        fixed = {"p": [(2, "cenario")]}
        self.assertEqual(block(counts, labels, 0, 2, 0)["cenario"], (0, 1))
        self.assertEqual(block(counts, labels, 0, 2, 0, fixed)["cenario"], (0, 0))
        self.assertEqual(block(counts, labels, 2, 3, 0, fixed)["normal"], (1, 1))
        for bad in ([(3, "normal")], [(2, "cenario")]*2, [(2, "unknown")]):
            with self.assertRaises(ValueError):
                block(counts, labels, 0, 2, 0, {"p": bad})

