"""TEST-009. Preparation only. No fitted estimator or test-set selection."""
from dataclasses import replace
import unittest

from src.mitm_ids.training import Row, prepare


def example(split, group, target="arp"):
    keys = ("A02", "A03") if target == "arp" else ("D03", "D04")
    return [Row(group + str(i), group, split, target, 107000 + 5000 * i,
                {keys[0]: i % 3, keys[1]: i % 2}, i % 2) for i in range(11)]


class Training(unittest.TestCase):
    def setUp(self):
        self.dev = example("train", "a") + example("validation", "b")

    def test_model_inputs(self):
        runs = prepare(self.dev, "arp")
        self.assertEqual(set(runs), {"logistic", "tree", "Random Forest", "XGBoost",
                                     "LightGBM", "LSTM", "1D-CNN"})
        for model, run in runs.items():
            temporal = model in ("LSTM", "1D-CNN")
            self.assertEqual(len(run.train), 2 if temporal else 11)
            self.assertEqual(len(run.train[0].x), 10 if temporal else 1)
            self.assertEqual(run.train[0].x[-1], (0, 1) if temporal else (0, 0))
            self.assertTrue(all(k.startswith("a") for x in run.train for k in x.ids))
            self.assertTrue(all(k.startswith("b") for x in run.validation for k in x.ids))
        self.assertEqual(runs["LSTM"].train[0].target, 1)

    def test_identity_and_invalid(self):
        for key in ("filename", "label", "id", "D04"):
            with self.assertRaises(ValueError):
                prepare([replace(self.dev[0], values={"A02": 0, key: 1})] + self.dev[1:], "arp")
        for bad in (None, float("inf"), float("nan")):
            with self.assertRaises(ValueError):
                prepare([replace(self.dev[0], values={"A02": bad, "A03": 0})] + self.dev[1:], "arp")

    def test_held_out_labels_cannot_affect_plan(self):
        holdout = example("test", "held")
        run = prepare(self.dev + holdout, "arp")
        changed = [replace(r, label=1-r.label, values={"id": None}) for r in holdout]
        self.assertEqual(run, prepare(self.dev + changed, "arp"))
        self.assertEqual(run, prepare(self.dev, "arp"))

    def test_support_and_contamination(self):
        for invalid in ([replace(r, label=0) if r.split == "train" else r for r in self.dev],
                        self.dev + [self.dev[0]], self.dev + example("validation", "a"),
                        self.dev + example("test", "b"), self.dev + example("train", "c", "dns")):
            with self.assertRaises(ValueError):
                prepare(invalid, "arp")

    def test_unique_ids_cannot_hide_shared_groups(self):
        twin = [replace(r, group="a") for r in self.dev[11:]]
        with self.assertRaisesRegex(ValueError, "identity or split"):
            prepare(self.dev[:11] + twin, "arp")

    def test_gap_blocks_temporal_candidates_only(self):
        plan = prepare(self.dev[:4] + self.dev[5:], "arp")
        self.assertIsNone(plan["Random Forest"].blocked)
        self.assertTrue(plan["LSTM"].blocked)
        self.assertTrue(plan["1D-CNN"].blocked)

    def test_separate_dns(self):
        runs = prepare(example("train", "d", "dns") + example("validation", "e", "dns"), "dns")
        self.assertEqual(runs["XGBoost"].columns, ("D03", "D04"))
