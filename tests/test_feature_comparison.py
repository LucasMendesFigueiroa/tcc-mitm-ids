import unittest
from src.mitm_ids.compare_features import compare
from src.mitm_ids.feature_overlap import profile


class Comparison(unittest.TestCase):
    def test_common_denominator_and_partial_history(self):
        a = ((1, 1, 1, 2, 0, 1, 0, None), "normal")
        b = ((1, 1, 1, 4, 0, 1, 0, 1), "cenario")
        stats = compare([a, b], "dns")
        self.assertEqual(stats["ausentes"], {"D07": 1})
        r = stats["comparacoes"]
        self.assertEqual(r["local"]["controle"]["minimo"], 1)
        self.assertEqual(r["local"]["ampliado"]["minimo"], 0)
        self.assertEqual(r["completo"]["controle"]["n"], 1)
        self.assertEqual(r["completo"]["controle"]["minimo"], 0)

    def test_no_complete_case(self):
        r = compare([((0, 0, None, None, None, 0, None), "normal")], "arp")
        self.assertIsNone(r["comparacoes"]["completo"]["ampliado"]["minimo"])

    def test_reference_inversion_preserves_collision(self):
        a, b = (0, 2, 1, 0, 1, 0, 1), (0, 2, 1, 1, 1, 0, 1)
        for x, y in (("normal", "cenario"), ("cenario", "normal")):
            stats = compare([(a, x), (b, y), (a, y)], "arp")["comparacoes"]["local"]
            self.assertEqual(stats["ampliado"]["minimo"], 1)
            self.assertEqual(stats["ampliado"]["mistos"], {"normal": 1, "cenario": 1})

    def test_overlap_counts_rows_not_vectors(self):
        rows = [((0, 1), "normal"), ((0, 1), "cenario"), ((0, 2), "normal")]
        result, xs = profile(rows, (0, 1), {(0, 1)})
        self.assertEqual(len(xs), 2)
        self.assertEqual(result["respostas_vistas"], 2)
        self.assertEqual(result["minimo"], 1)

