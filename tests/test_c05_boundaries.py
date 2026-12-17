"""C05: invented provenance and relative clocks only."""
import unittest
from src.mitm_ids.boundaries import summarize


class Boundaries(unittest.TestCase):
    def setUp(self):
        self.parts = {"x": 3, "y": 2, "z": 2}
        self.events = [
            ("x", 1, 1, 0, "dns", "1"),
            ("x", 3, 4, 1, "arp", "2"),
            ("y", 2, 6, 1, "dns", ""),
            ("z", 1, 7, 75, "dns", "1"),
            ("z", 2, 8, 76, "arp", "2"),
        ]

    def test_gap_and_tie_do_not_make_sessions(self):
        groups, edges = summarize(self.parts, self.events)
        self.assertEqual([e["todos_s"] for e in edges], [0, 74])
        self.assertEqual(groups[-1]["defasagem_final"], 1)
        self.assertTrue(all(e["dns_s"] is None and e["arp_s"] is None for e in edges))
        self.assertEqual(groups[1]["dns"], 0)

    def test_paired_responses_exclude_queries(self):
        self.events[2] = ("y", 2, 6, 1, "dns", "1")
        self.events[-1] = ("z", 2, 8, 76, "dns", "0")
        _, edges = summarize(self.parts, self.events)
        self.assertEqual([e["dns_s"] for e in edges], [1, 74])

    def test_invalid_order_frame_or_time(self):
        for bad in [("y", 2, 4, 1), ("y", 1, 5, 0), ("y", 3, 7, 1),
                    ("y", 2, 5, 1), ("other", 2, 6, 1)]:
            events = self.events.copy()
            events[2] = (*bad, "dns", "")
            with self.assertRaises(ValueError):
                summarize(self.parts, events)

    def test_missing_or_reordered_parts(self):
        for events in [self.events[:3], self.events[2:], self.events[::-1]]:
            with self.assertRaises(ValueError):
                summarize(self.parts, events)
