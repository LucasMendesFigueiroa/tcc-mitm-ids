"""TEST-005: apenas origens e identificadores inventados."""
import unittest
from dataclasses import replace
from hashlib import sha256

from src.mitm_ids.partitions import Group, Vector, audit_plan


def group(name, destination):
    return Group(name, destination, 0, 107, (sha256(name.encode()).hexdigest(),),
                 (name + "-session",), (name + "-episode",), (name + "-raw",))


TRAIN = group("a", "train")
TEST = group("b", "test")
PLAN = (TRAIN, TEST)
SEQUENCE = tuple(Vector("a", t) for t in range(62, 108, 5))


class Isolation(unittest.TestCase):
    def test_earliest_dependency_can_come_from_later_vector(self):
        seq = SEQUENCE[:1] + (Vector("a", 67, 6),) + SEQUENCE[2:]
        with self.assertRaisesRegex(ValueError, "boundary"):
            audit_plan(PLAN, (seq,))

    def test_paired_views_same_session_same_destination(self):
        twin = replace(TEST, destination="train", sessions=TRAIN.sessions)
        with self.assertRaisesRegex(ValueError, "sessions"):
            audit_plan((TRAIN, twin), ())

    def test_copy_between_groups(self):
        for field in ("hashes", "sessions", "episodes", "observations"):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, field):
                audit_plan((TRAIN, replace(TEST, **{field: getattr(TRAIN, field)})), ())

    def test_sequence_across_partitions(self):
        with self.assertRaisesRegex(ValueError, "mixed"):
            audit_plan(PLAN, (SEQUENCE[:-1] + (Vector("b", 107),),))

    def test_crossing_107_seconds(self):
        with self.assertRaisesRegex(ValueError, "boundary"):
            audit_plan(PLAN, (tuple(Vector("a", v.end - 1) for v in SEQUENCE),))

    def test_inclusive_start_exclusive_end(self):
        proof = audit_plan(PLAN, (SEQUENCE,))
        self.assertEqual(proof["ranges"], [("a", 0, 107)])
        self.assertEqual(proof["overlap"], {"train/test": (0, 0)})
        self.assertEqual(proof["support"]["train"], (1, 1, 1))
        self.assertEqual(proof["support"]["test"], (1, 1, 0))
        self.assertEqual(proof["sha256"], audit_plan(PLAN, (SEQUENCE,))["sha256"])
        self.assertNotEqual(proof["sha256"], audit_plan(PLAN, ())["sha256"])

    def test_gaps_additional_history_and_end(self):
        for seq in (SEQUENCE[:2] + SEQUENCE[3:],
                    (Vector("a", 62, 1),) + SEQUENCE[1:],
                    tuple(Vector("a", v.end + 1) for v in SEQUENCE)):
            with self.assertRaises(ValueError):
                audit_plan(PLAN, (seq,))

    def test_invalid_groups_and_collision(self):
        for invalid in (replace(TEST, name="a"), replace(TEST, end=0),
                        replace(TEST, observations=()), replace(TEST, hashes=("x",)),
                        replace(TEST, destination="other")):
            with self.assertRaises(ValueError):
                audit_plan((TRAIN, invalid), ())
        with self.assertRaises(ValueError):
            audit_plan(PLAN, ((Vector("unknown", 62),),))
