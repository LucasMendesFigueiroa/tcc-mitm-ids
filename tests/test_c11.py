import unittest
from src.mitm_ids.metrics import episode, evaluate


class Metrics(unittest.TestCase):
    def test_hand_calculation(self):
        truth = [1]*50 + [0]*950
        predicted = [1]*40 + [0]*10 + [1]*8 + [0]*942
        out = evaluate(enumerate(truth), enumerate(predicted))
        self.assertEqual((out["tp"], out["fp"], out["tn"], out["fn"]), (40,8,942,10))
        self.assertAlmostEqual(out["f1"], 80/98)
        self.assertAlmostEqual(out["fpr"], 8/950)
        self.assertEqual(out["recall"], .8)

    def test_missing_class(self):
        out = evaluate([(1, 1)], [(1, 1)])
        self.assertIsNone(out["fpr"])
        self.assertFalse(out["both_classes"])
        self.assertIsNone(evaluate([], [])["precision"])

    def test_abstention_and_unknown(self):
        out = evaluate(enumerate([0, 1, None, -1]), enumerate([0, None, 1, 1]))
        self.assertEqual((out["tn"], out["abstained"], out["unknown"], out["transition"]), (1,1,1,1))
        self.assertEqual(out["coverage"], .5)
        self.assertIsNone(out["recall"])

    def test_duplicate_missing_and_bad_pairs(self):
        for ref, pred in [([(1,0)]*2, [(1,1)]), ([(1,1)], [(1,0)]*2),
                          ([(1,0)], [(2,0)]), ([(1,1)], [(1,-1)])]:
            with self.assertRaises(ValueError):
                evaluate(ref, pred)

    def test_delay_overlap_and_censoring(self):
        out = episode(10, 20, [(8,12), (14,18), (15,19), (20,25)])
        self.assertEqual(out, dict(prior=1, delay=4, censored=False, fraction=.7))
        missed = episode(10,20,[(4,11),(20,21)])
        self.assertTrue(missed["censored"])
        self.assertIsNone(missed["delay"])
        self.assertEqual(episode(10,20,[(10,12)])["delay"], 0)
        with self.assertRaises(ValueError):
            episode(10,20,[(10,12),(10,12)])
