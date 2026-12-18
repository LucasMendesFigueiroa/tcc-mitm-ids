"""Acceptance examples for the toy comparison. No input from the study."""
from random import Random
import unittest
from src.mitm_ids.forest_fixture import build, predict, experiment


class ForestFixture(unittest.TestCase):
    def test_constant_leaf(self):
        for labels in ([0, 0], [1, 1], [1, 0]):
            rows = [((1, 1), y) for y in labels]
            tree = build(rows, Random(9), 3)
            self.assertEqual(predict(tree, (2, 2)), sum(labels)/2)

    def test_single_split_and_depth(self):
        rows = [((0, 0), 0), ((4, 4), 1)]
        tree = build(rows, Random(9), 1)
        self.assertEqual(predict(tree, (2, 2)), 0)
        self.assertEqual(predict(tree, (3, 3)), 1)
        self.assertEqual(predict(build(rows, Random(9), 0), (3, 3)), .5)

    def test_fixed_control_and_probabilities(self):
        run = experiment()
        self.assertEqual(run["regra"]["tp"], 2)
        self.assertEqual(run["regra"]["tn"], 3)
        self.assertEqual(run["regra"]["fp"], 1)
        self.assertEqual(run["floresta"]["scored"], 6)
        self.assertTrue(all(0 <= p <= 1 for p in run["escores"]))
        self.assertEqual([int(s > .5) for s in run["escores"]], [0, 0, 1, 0, 1, 1])
        self.assertEqual(run["pares"]["classes"][0]["rule_match"], 1)
        self.assertEqual(run["pares"]["classes"][0]["model_match"], 1)
        self.assertEqual(run["pares"]["classes"][1]["both_match"], 2)
        self.assertEqual(run, experiment())

    def test_held_out_truth_does_not_change_scores(self):
        altered = experiment(invert_reference=True)
        run = experiment()
        self.assertEqual(run["escores"], altered["escores"])
        self.assertEqual(run["floresta"]["tp"], altered["floresta"]["fp"])
        self.assertEqual(run["floresta"]["tn"], altered["floresta"]["fn"])
