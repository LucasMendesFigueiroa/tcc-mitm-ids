from collections import Counter
import csv
import io
import unittest
from src.mitm_ids.awid_features import (claim, number, route, vectors, decode_csv,
                                          FIELDS, COLUMNS, KEY)


def event(t, p="arp", pair=(1, 1), reply=True):
    code = str(int(reply) + int(p == "arp"))
    return (t, p, code, pair, (1, 2, 0, 1, 0) if p == "dns" else (), (p,))


class Att21(unittest.TestCase):
    def test_claim_excludes_non_unicast_and_probe(self):
        values = ["1", "0x0800", "6", "4", "192.0.2.1", "02:00:00:00:00:01"]
        self.assertIsNotNone(claim(values))
        for i, v in [(4, "0.0.0.0"), (2, "4"), (5, "ff:ff:ff:ff:ff:ff"), (5, "bad")]:
            self.assertIsNone(claim(values[:i] + [v] + values[i+1:]))

    def test_padded_ipv4_ethertype(self):
        values = ["1", "0x0800", "6", "4", "192.0.2.1", "02:00:00:00:00:01"]
        original = claim(values)
        values[1] = "0x00000800"
        self.assertEqual(original, claim(values))
        values[1] = "0x000086dd"
        self.assertIsNone(claim(values))

    def test_valid_zero_distinct_from_missing(self):
        self.assertEqual(number("0"), 0)
        for v in ("", "0,0", "65536", "-1", "x"):
            self.assertIsNone(number(v))
        self.assertIsNone(route("192.0.2.1", "256"))
        self.assertIsNone(route("not-an-ip", "64"))

    def test_window_boundaries_and_manual_counts(self):
        xs = [event(4, pair=(1, 4)), event(5), event(59, pair=(1, 2)),
              event(60, pair=(2, 2), reply=False), event(64), event(65)]
        self.assertEqual(list(vectors(xs))[0][1], (1, 1, 1, 1, 2, 1, 2))

    def test_dns_server_diversity_and_current(self):
        xs = [event(t, "dns", (1, ttl)) for t, ttl in [(4, 1), (5, 64), (62, 63), (65, 60)]]
        self.assertEqual(list(vectors(xs))[0][1], (0, 1, 1, 2, 0, 1, 0, 2))

    def test_renaming_and_future_and_same_second(self):
        def prefix(i):
            return [event(60, pair=(1+i, 2+i)), event(65, pair=(1+i, 2+i))]
        ref = list(vectors(prefix(0)))
        self.assertEqual(ref, list(vectors(prefix(10))))
        self.assertEqual(ref, list(vectors(prefix(0)+[event(65), event(66)]))[:1])
        self.assertEqual(ref, list(vectors([prefix(0)[0], event(65), prefix(0)[1]]))[1:])

    def test_reset_and_missing(self):
        rows = [event(373), event(438), event(439, pair=None)]
        self.assertEqual(list(vectors(rows))[-1][1], (0, 1, None, None, 1, 0, 1))
        self.assertEqual(list(vectors([event(439)]))[0][1], (0, 0, 0, 0, None, 0, None))
        self.assertFalse(list(vectors([event(374), event(438)])))

    def test_forbidden_inputs(self):
        self.assertNotIn("label", FIELDS)
        for cols in COLUMNS.values():
            self.assertFalse(set(KEY) & set(cols))

    def test_csv_excludes_class_and_rejects_bad_join(self):
        def source(label):
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(list(FIELDS)+["Label"]+["other"]*237)
            w.writerow(["9", "", "1"]+[""]*8+["1","0","0","0","1",label]+[""]*237)
            buf.seek(0)
            return buf
        def read(label, ordinal):
            ev = iter([("A-00", ordinal, 9, 66, "dns", "1")])
            return list(decode_csv(source(label), "A-00", 1, ev, Counter()))
        self.assertEqual(read("normal", 1), read("cenario", 1))
        with self.assertRaises(ValueError):
            read("normal", 2)

    def test_clock(self):
        with self.assertRaises(ValueError):
            list(vectors([event(80), event(79)]))

