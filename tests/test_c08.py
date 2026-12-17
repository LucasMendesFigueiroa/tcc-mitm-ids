import unittest
from dataclasses import replace

from test_c07 import example
from src.mitm_ids.rules import baseline, combine, decide


class Rules(unittest.TestCase):
    def test_link_evidence_and_incompatible_source(self):
        ev = example()
        paired = replace(ev[3], status="paired")
        self.assertIsNone(decide(paired).alert)
        self.assertTrue(decide(replace(paired, mismatch=True)).alert)
        self.assertTrue(decide(replace(ev[5], source_incompatible=True)).alert)
        self.assertIsNone(combine([paired], end=65000, covered=True)["arp"])

    def test_dissector_contract(self):
        for method in ("B1", "B2"):
            self.assertIsNone(baseline(method, supported=False).alert)
            self.assertFalse(baseline(method, supported=True).alert)
            self.assertTrue(baseline(method, supported=True, indicator=True).alert)
            self.assertIsNone(baseline(method, supported=True, ready=False).alert)
        self.assertTrue(baseline("B2", supported=True, retransmitted=True).alert)
        self.assertIsNone(baseline("B2", supported=True, response=False).alert)

    def test_reference_and_legitimate(self):
        ev = example()
        self.assertTrue(decide(ev[3]).alert)
        self.assertFalse(decide(replace(ev[3], authorized=True)).alert)
        self.assertFalse(decide(ev[2]).alert)
        self.assertFalse(decide(ev[6]).alert)
        self.assertTrue(decide(ev[7]).alert)
        self.assertIsNone(decide(replace(ev[7], ready=False)).alert)
        self.assertFalse(decide(replace(ev[7], status="missing")).alert)

    def test_four_outcomes(self):
        ev = example()
        for arp in (False, True):
            for dns in (False, True):
                events = [ev[3 if arp else 2], ev[7 if dns else 6]]
                self.assertEqual(combine(events, end=65000, covered=True), {"arp": arp, "dns": dns})
        self.assertEqual(combine([ev[3]], end=65000, covered=False), {"arp": True, "dns": None})
        self.assertEqual(combine([ev[8]], end=65000, covered=True), {"arp": False, "dns": False})
