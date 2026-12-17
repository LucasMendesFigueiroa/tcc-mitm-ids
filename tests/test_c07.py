"""Oráculo manual do §6.3. Tempos em ms, dados inteiramente fictícios."""
from dataclasses import replace
import unittest

from src.mitm_ids.features import observe, window, window_count
from src.mitm_ids.state import Scope

SCOPE = Scope("train", "s1", "lan", "a")


def example():
    reply = dict(op=2, sha="G", spa="gateway", tha="H1", tpa="host")
    query = dict(src=("host", 53001), dst=("resolver", 53), ident=31, question="shop.")
    answer = dict(query, src=query["dst"], dst=query["src"], response=True)
    events = [
        (55000, "arp", reply),
        (60100, "arp", dict(op=1, spa="host", sha="H1", tpa="gateway")),
        (60110, "arp", reply),
        (63000, "arp", dict(reply, sha="M")),
        (64000, "dns", query),
        (64010, "dns", dict(answer, answers=("a", "b"))),
        (64015, "dns", dict(answer, answers=("b", "a"))),
        (64028, "dns", dict(answer, answers=("c",))),
        (65000, "arp", reply),
    ]
    return list(observe(SCOPE, events, start=0))


class Features(unittest.TestCase):
    def test_zero_latency_has_no_ratio(self):
        events = example()
        events[5] = replace(events[5], latency=0)
        out = window(events, 65000, start=0)
        self.assertIsNone(out.values["D05"])
        self.assertIn("D05", out.reasons)

    def test_manual(self):
        events = example()
        out = window(events, 65000, start=0)
        self.assertEqual(out.values, dict(A02=1, A03=.5, A06=2, A07=1, A09=None,
                                         D03=2/3, D04=1/3, D05=1))
        self.assertEqual(events[5].latency, 10)
        self.assertEqual(out.reasons, {"A09": "intervals"})
        self.assertEqual(out.support["A03"], (1, 2))
        self.assertEqual(out.support["D04"], (1, 3))

    def test_exclusive_and_future(self):
        events = example()
        prefix = window(events[:-1], 65000, start=0)
        self.assertEqual(prefix, window(events + [replace(events[-1], ms=70000)], 65000, start=0))
        self.assertEqual(prefix, window(events, 65000, start=0))

    def test_empty_missing_and_history(self):
        out = window([], 65000, start=0)
        self.assertEqual(out.values["A02"], 0)
        self.assertEqual(out.reasons["D04"], "denominator")
        self.assertIsNone(out.values["A06"])
        self.assertTrue(all(x is None for x in window([], 65000, start=0, covered=False).values.values()))
        self.assertEqual(window([], 5000, start=0).reasons["D05"], "warmup")
        self.assertEqual(window_count(900000), 896)
        self.assertEqual(window_count(4999), 0)

    def test_order_domain_and_variation(self):
        events = example()
        with self.assertRaises(ValueError):
            window(events[::-1], 66000, start=0)
        with self.assertRaises(ValueError):
            window(events + [replace(events[-1], scope=Scope("test","s1","lan","a"))], 66000, start=0)
        periodic = [replace(events[0], ms=ms) for ms in (50000,51000,52000,53000)]
        self.assertEqual(window(periodic, 65000, start=0).values["A09"], 0)
