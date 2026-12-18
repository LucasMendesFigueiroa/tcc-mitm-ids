from collections import Counter
import unittest
from src.mitm_ids.recover_labels import check_row, reconcile, Timeline, Invalid


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.ar = ("3", "12", "2", "", "Normal")
        self.ev = dict(fonte="A-00", ordinal="2", mensagem="1", alvo="arp",
                       qualidade="exportado", origens="2", frame_declarado="3",
                       disponivel_ns_rel="0", op_ou_qr="2")

    def read(self, row, **changes):
        return check_row(row, "A-00", 2, Timeline(), iter([self.ev | changes]), Counter())

    def test_arp_key_no_truth(self):
        self.assertEqual(self.read(self.ar), ("A-00", "2", "1", "arp", "normal", ""))

    def test_dns_scenario(self):
        row = ("3", "12", "", "1", "Website_spoofing")
        self.assertEqual(self.read(row, alvo="dns", op_ou_qr="1"),
                         ("A-00", "2", "1", "dns", "cenario", ""))

    def test_unknown_label_and_ambiguous_row(self):
        for row in (None, self.ar[:-1]+("?",), ("3", "12", "2", "1", "normal")):
            with self.assertRaises(Invalid):
                self.read(row)

    def test_wrong_join_or_value(self):
        for field in self.ev:
            with self.subTest(field=field), self.assertRaises(Invalid):
                self.read(self.ar, **{field: "99"})

    def test_no_response(self):
        for qr, code in (("0", "0"), ("1,1", "")):
            self.assertIsNone(self.read(("3", "12", "", qr, "normal"), alvo="dns", op_ou_qr=code))
        self.assertIsNone(self.read(("3", "12", "", "", "normal")))

    def test_missing_duplicate(self):
        events = iter([self.ev])
        for_call = (self.ar, "A-00", 2, Timeline(), events, Counter())
        check_row(*for_call)
        with self.assertRaises(Invalid):
            check_row(*for_call)

    def test_margins(self):
        reconcile(Counter(normal=1), dict(normal="1", cenario="0"))
        with self.assertRaises(Invalid):
            reconcile(Counter(normal=1), dict(normal="0", cenario="1"))

