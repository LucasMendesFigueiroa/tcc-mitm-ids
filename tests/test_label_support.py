import unittest
from src.mitm_ids.label_support import category


class PartKind(unittest.TestCase):
    def test_minorities_are_preserved(self):
        self.assertEqual(category(dict(normal=100, cenario=1)), "mista")
        self.assertEqual(category(dict(normal=1, cenario=0)), "normal")
        self.assertEqual(category(dict(normal=0, cenario=1)), "cenario")

    def test_unknown_is_not_normal(self):
        for n in (0, -1, None):
            with self.assertRaises(ValueError):
                category(dict(normal=n, cenario=0))
