import unittest
from unittest.mock import Mock
from src.mitm_ids.events import Registry, reconcile, from_packets, Timeline, epoch
from src.mitm_ids.capture import Invalid
from examples import WIFI, classic, cases, udp, QUERY


class Events(unittest.TestCase):
    def test_import_twice_and_copies(self):
        registry = Registry()
        self.assertEqual(registry.register("a", "same"), "a")
        self.assertEqual(registry.register("b", "same"), "a")
        frames = list(from_packets(classic(udp(QUERY), udp(QUERY))))
        sink = Mock()
        count = reconcile("a", frames + frames, Mock(), sink)
        self.assertEqual((count["dns"], count["reimportados"]), (2, 2))
        self.assertEqual(sink.writerow.call_count, 2)

    def test_unpaired_retry(self):
        raw = WIFI[:9] + b"\x09" + WIFI[10:]
        n, status, events = next(from_packets(classic(raw, link=127)))
        self.assertEqual((n, status, len(events), events[0][-1]), (1, "arp_retry", 1, 1))

    def test_uncertain_views(self):
        registry = Registry()
        sink = Mock()
        for sid in ("sensor_1", "sensor_2"):
            owner = registry.register(sid, "different_" + sid)
            reconcile(owner, from_packets(classic(udp(QUERY))), Mock(), sink)
        self.assertEqual([x.args[0][0] for x in sink.writerow.call_args_list], ["sensor_1", "sensor_2"])

    def test_provenance(self):
        a, b = from_packets(cases()["T05"])
        self.assertEqual((len(a[2]), b[2][0][3]), (0, (1, 2)))
        sink = Mock()
        reconcile("a", from_packets(cases()["T06"]), Mock(), sink)
        self.assertEqual([x.args[0][:3] for x in sink.writerow.call_args_list],
                         [("a", 1, 1), ("a", 1, 2)])

    def test_clock_and_gap(self):
        clock = Timeline()
        self.assertEqual(clock.elapsed(epoch("1.000000002")), 0)
        self.assertEqual(clock.elapsed(epoch("1.000000009")), 7)
        self.assertIsNone(epoch(""))
        with self.assertRaisesRegex(Invalid, "ordinal_ausente"):
            reconcile("a", [(2, "sem_evento", [])], Mock(), Mock())
