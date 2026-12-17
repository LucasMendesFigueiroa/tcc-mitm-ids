from collections import Counter
import unittest
from src.mitm_ids.audit import control, targets, temporal
from src.mitm_ids.capture import Invalid


class Reference(unittest.TestCase):
    def setUp(self):
        self.good = dict(independente=True, vigente=True, vinculo_inequivoco=True, parecer="legitimo")
        self.bad = dict(self.good, parecer="falsificado")

    def test_legitimate(self):
        self.assertEqual(targets(self.good, self.good), (0, 0))

    def test_phase_only(self):
        self.assertEqual(targets({"fase": True}, {"qr": 1}), (None, None))

    def test_simultaneous(self):
        self.assertEqual(targets(self.bad, self.bad), (1, 1))

    def test_ambiguous(self):
        self.assertEqual(targets(dict(self.bad, vigente=False),
                                 dict(self.good, vinculo_inequivoco=False)), (None, None))

    def test_independent_heads(self):
        self.assertEqual(targets(self.bad, None), (1, None))

    def test_temporal_strict(self):
        result = temporal([(0, True), (0, False), (10**9, False), (2*10**9, True)])
        self.assertEqual(result, dict(amplitude_s=2, normais_internos=1, segundos_mistos=1))
        with self.assertRaises(Invalid):
            temporal([(None, True)])

    def test_mixed_fields(self):
        c = Counter()
        control(c, "normal", "1", "0")
        control(c, "cenario", "", "1,0")
        self.assertEqual((c["normal_ambos"], c["normal_qr_sem_arp"], c["cenario_qr_incerto"]),
                         (1, 0, 1))
