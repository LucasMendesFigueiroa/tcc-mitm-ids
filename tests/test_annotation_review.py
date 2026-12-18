import unittest
from src.mitm_ids.annotation_review import selection


class Review(unittest.TestCase):
    def test_interval_and_either_side(self):
        for n in (16410, 2668583):
            self.assertEqual(selection(n, "x", "", {"x"}), "dentro")
            self.assertEqual(selection(n, "", "x", {"x"}), "dentro")
        self.assertEqual(selection(16409, "x", "x", {"x"}), "fora")
        self.assertEqual(selection(2668584, "x", "x", {"x"}), "fora")

    def test_uncertain_is_not_a_negative(self):
        other = "02:00:00:00:00:01"
        self.assertEqual(selection(16410, other, "", {"x"}), "incerto")
        self.assertEqual(selection(16410, other, other, {"x"}), "fora")

