"""C10. Independent batch oracle over the symbolic C07/C08 fixture."""
from dataclasses import replace
import random
import unittest

from test_c07 import SCOPE, example
from src.mitm_ids.features import window
from src.mitm_ids.rules import combine
from src.mitm_ids.replay import replay


def simulate(events, stop=70500, **kwargs):
    return replay(iter(events), scope=SCOPE, start=0, stop=stop, **kwargs)


class Replay(unittest.TestCase):
    def test_shifted_clocks_and_expiring_history(self):
        # Exercise the scheduler only. Re-timed events are not C06 transitions.
        rng = random.Random(5)
        templates = example()
        for i in range(30):
            start = i * 107
            events = sorted((replace(rng.choice(templates), ms=start + rng.randrange(1357) * 100)
                             for _ in range(75)), key=lambda e: e.ms)
            out = replay(iter(events), scope=SCOPE, start=start, stop=start + 135780)
            self.assertEqual(len(out.rows), 131)
            for row in out.rows:
                prefix = [e for e in events if e.ms < row.end]
                self.assertEqual(row.window, window(prefix, row.end, start=start))
                self.assertEqual(row.count, sum(e.ms >= row.end - 5000 for e in prefix))
                expected = (combine(prefix, end=row.end, covered=True) if row.end - start >= 62000
                            else {"arp": None, "dns": None})
                self.assertEqual(row.alerts, expected)

    def test_causal_batch_parity(self):
        events = example()
        run = simulate(events)
        self.assertEqual([r.end for r in run.rows], list(range(5000, 70001, 1000)))
        for row in run.rows:
            prefix = [e for e in events if e.ms < row.end]
            expected = window(prefix, row.end, start=0)
            self.assertEqual(row.scope, SCOPE)
            self.assertEqual(row.count, sum(e.ms >= row.end - 5000 for e in prefix))
            self.assertEqual(row.window.reasons, expected.reasons)
            self.assertEqual(row.window.support, expected.support)
            self.assertEqual(row.window.values.keys(), expected.values.keys())
            for key, value in expected.values.items():
                if isinstance(value, float):
                    self.assertAlmostEqual(row.window.values[key], value, delta=1e-6)
                else:
                    self.assertEqual(row.window.values[key], value)
            expected_alerts = (combine(prefix, end=row.end, covered=True) if row.end >= 62000
                               else {"arp": None, "dns": None})
            self.assertEqual(row.alerts, expected_alerts)
        row = run.rows[60]
        self.assertEqual((row.end, row.count, row.alerts), (65000, 7, {"arp": True, "dns": True}))
        self.assertEqual(row.window.values["A03"], .5)
        self.assertEqual(row.window.values["D04"], 1/3)

    def test_silence_and_coverage(self):
        rows = simulate([]).rows
        self.assertEqual(rows[56].alerts, {"arp": None, "dns": None})
        self.assertEqual(rows[57].alerts, {"arp": False, "dns": False})
        silent = simulate([], covered=False).rows[-1]
        self.assertEqual(silent.alerts, {"arp": None, "dns": None})
        self.assertEqual(silent.window.reasons["D04"], "coverage")

    def test_ties_at_end(self):
        events = [replace(example()[i], ms=65000) for i in (3, 7)]
        rows = simulate(events, stop=71000).rows
        self.assertEqual([r.count for r in rows[60:]], [0, 2, 2, 2, 2, 2, 0])
        self.assertEqual(rows[61].alerts, {"arp": True, "dns": True})
        self.assertEqual(rows[-1].count, 0)

    def test_terminal_accounting(self):
        tail = replace(example()[0], ms=70200)
        out = simulate(example() + [tail])
        self.assertEqual((len(out.rows), out.received, out.tail_ms, out.tail_events), (66, 10, 500, 1))
        short = simulate([replace(tail, ms=1)], stop=4999)
        self.assertEqual((short.rows, short.tail_ms, short.tail_events), ((), 4999, 1))
        self.assertEqual(simulate([], stop=65000).tail_ms, 0)

    def test_reject_incompatible_inputs(self):
        event = example()[0]
        for bad in (None, replace(event, target="other"), replace(event, ready=1),
                    replace(event, status="unknown"), replace(event, status="query"),
                    replace(event, scope=replace(SCOPE, session="other")),
                    replace(event, ms=70500), replace(event, ms=-1)):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                simulate([bad])
        with self.assertRaises(ValueError):
            simulate(example()[::-1])
        with self.assertRaises(ValueError):
            simulate([], schema="unknown")
        with self.assertRaises(ValueError):
            simulate([], stop=0)

    def test_limit_and_history_expiry(self):
        with self.assertRaises(OverflowError):
            simulate(example(), capacity=1)
        first = example()[0]
        run = simulate([replace(first, ms=100), replace(first, ms=61001)], capacity=1)
        self.assertEqual(run.received, 2)
        self.assertIsNone(run.rows[-1].window.values["A09"])
