import unittest
from src.mitm_ids.label_conflicts import histogram, compare
from src.mitm_ids.check_labels import align, describe, observations


class CheckLabelsTests(unittest.TestCase):
    def setUp(self):
        self.events = [("A-00", 1, 3, 5, "dns", "0"), ("A-00", 2, 4, 5, "dns", "1")]
        self.row = ["A-00", "2", "1", "dns", "cenario", ""]

    def test_key_match_despite_time_tie(self):
        rows = list(align(self.events, iter([self.row]), {("A-00", 2, "dns"): "cenario"}))
        self.assertEqual([r[-1] for r in rows], [None, "cenario"])

    def test_duplicate_missing_and_spurious_reference(self):
        for bad in ([], [self.row] * 2, [self.row[:-1]+["1"]], [self.row[:-2]+["?", ""]]):
            with self.assertRaises(ValueError):
                list(align(self.events, iter(bad), {}))

    def test_sample_disagrees(self):
        with self.assertRaises(ValueError):
            list(align(self.events, iter([self.row]), {("A-00", 2, "dns"): "normal"}))

    def test_collision_not_rate(self):
        d = describe([(2, (1, 2), "normal"), (2, (1, 2), "cenario"),
                      (7, (1, 2), "normal"), (8, (2, 1), "cenario")])
        self.assertEqual((d["segundos_mistos"], d["vetores_mistos"], d["divergencias_minimas"]),
                         (1, 1, 1))
        self.assertEqual(d["regra_sinaliza"], {"normal": 2, "cenario": 1})

    def test_histogram_respects_reset_and_wait(self):
        rows = [(0, "0", None), (65, "0", None), (66, "1", "normal"), (66, "1", "cenario")]
        self.assertEqual(histogram(rows, "dns", 1, 67), {(1, 0): {"normal": 1, "cenario": 1}})
        self.assertFalse(histogram(rows, "dns", 2, 67))

    def test_shared_counts_and_strict_percentile(self):
        cells = {(0, 0): {"normal": 2, "cenario": 1}}
        fit = dict(mean=[0, 0], sd=[1, 1], sign=1)
        ref = dict(respostas=cells[0, 0], regra_sinaliza={}, pcad_sinaliza={}, vetores=1,
                   divergencias_minimas=1)
        self.assertEqual(compare(cells, fit, 0, ref), cells[0, 0])
        with self.assertRaises(ValueError):
            compare(cells, fit, 0, ref | {"divergencias_minimas": 0})

    def test_time_isolation_and_excluded_current_second(self):
        series = [(0, "0", None), (1, "1", "normal"), (2, "0", None),
                  (2, "1", "cenario"), (3, "1", "normal")]
        self.assertEqual(list(observations(series, "dns", 1, 3, 1)), [(2, (0, 1), "cenario")])

