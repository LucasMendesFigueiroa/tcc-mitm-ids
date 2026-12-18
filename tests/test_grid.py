import unittest
from dataclasses import replace
from src.mitm_ids.training import Row, prepare


def dense():
    return [Row(g + str(i), g, split, "dns", start + 65000 + i * 1000,
                {"D03": i / 50}, i % 2)
            for g, split, start in (("a", "train", 0), ("b", "validation", 123))
            for i in range(51)]


class FixedGrid(unittest.TestCase):
    starts = {"a": 0, "b": 123}

    def test_phase_per_group(self):
        plans = prepare(dense(), "dns", origins_ms=self.starts)
        self.assertEqual(len(plans["tree"].train), 11)
        self.assertEqual(len(plans["LSTM"].validation), 2)
        self.assertEqual(plans["LSTM"].validation[0].ids,
                         tuple("b" + str(i) for i in range(0, 50, 5)))
        self.assertFalse(plans["1D-CNN"].blocked)

    def test_matched_instants(self):
        plans = prepare(dense(), "dns", origins_ms=self.starts, common=True)
        for p in plans.values():
            self.assertEqual([s.ids[-1] for s in p.train], ["a45", "a50"])
            self.assertEqual([s.ids[-1] for s in p.validation], ["b45", "b50"])

    def test_missing_time_cannot_shift_grid(self):
        rows = [r for r in dense() if r.uid not in {"a1", "a25"}]
        plan = prepare(rows, "dns", origins_ms=self.starts)
        self.assertFalse(plan["tree"].blocked)
        self.assertTrue(plan["LSTM"].blocked)
        common = prepare(rows, "dns", origins_ms=self.starts, common=True)
        self.assertTrue(all(p.blocked for p in common.values()))

    def test_origin_required_and_holdout_isolated(self):
        for origins in ({}, {"a": -1, "b": 123}, {"a": 0, "b": 90000}):
            with self.assertRaises(ValueError):
                prepare(dense(), "dns", origins_ms=origins)
        holdout = replace(dense()[0], uid="z", group="c", split="test",
                          label=None, values={"id": None})
        self.assertEqual(prepare(dense(), "dns", origins_ms=self.starts),
                         prepare(dense() + [holdout], "dns", origins_ms=self.starts))

