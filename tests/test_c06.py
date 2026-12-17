"""TEST-006. The labels below denote invented entities, never packet values."""
import unittest
from src.mitm_ids.state import Scope, State

SCOPE = Scope("train", "session", "lan", "sensor")
Q = dict(src=("host", 1000), dst=("resolver", 53), ident=4, question="One.")
R = dict(src=Q["dst"], dst=Q["src"], ident=4, question="one",
         response=True, answers=("b", "a"))
REQ = dict(op=1, spa="client", sha="c", tpa="server", broadcast=True)
REP = dict(op=2, spa="server", sha="s", tpa="client", tha="c")


class StateTest(unittest.TestCase):
    def test_authorized_claim_stops_repetition(self):
        self.s.arp(0, **REQ)
        new = REQ | {"sha": "other"}
        self.assertEqual(self.s.arp(1, **new).change, "conflict")
        self.assertTrue(self.s.arp(2, **new).repeated_conflict)
        self.s.arp(3, **new, authorized=True)
        self.assertFalse(self.s.arp(4, **new).repeated_conflict)

    def test_compare_with_first_not_last_complete_answer(self):
        self.s.dns(0, **Q)
        self.s.dns(1, **R)
        changed = R | {"answers": ("z",)}
        self.assertEqual(self.s.dns(2, **changed).status, "different")
        self.assertEqual(self.s.dns(3, **changed).status, "different")
        self.assertEqual(self.s.dns(4, **R).status, "same")

    def setUp(self):
        self.s = State(SCOPE)

    def test_reference_traces_for_appendix(self):
        s = self.s
        arp = [s.arp(0, **REQ), s.arp(1, **REP), s.tick(2000),
               s.tick(60000), s.tick(60001)]
        self.assertEqual([(t.before, t.after) for t in arp],
                         [(0, 2), (2, 3), (3, 2), (2, 1), (1, 0)])
        self.assertEqual(arp[1].candidates, (1,))
        self.assertEqual(s.expirations, {"request": 1, "claim": 2})
        s = State(SCOPE)
        tcp = dict(transport="tcp", connection="x")
        dns = [s.dns(0, **Q), s.dns(1, **R, truncated=True),
               s.dns(2, **Q, **tcp), s.dns(3, **R, **tcp),
               s.tick(2000), s.tick(2002)]
        self.assertEqual([(t.before, t.after) for t in dns],
                         [(0, 1), (1, 2), (2, 3), (3, 4), (4, 2), (2, 0)])
        self.assertEqual((dns[2].related, dns[3].candidates), ((1,), (3,)))
        self.assertEqual(s.expirations, {"query": 2, "tc": 1, "answer": 1})

    def test_probe_announcement_proxy_authorized_conflict(self):
        s = self.s
        self.assertEqual(s.arp(0, **(REQ | {"spa": "0"})).after, 0)
        announce = REQ | {"tpa": "client"}
        first = s.arp(1, **announce)
        self.assertEqual((first.status, first.previous, first.after), ("announcement", (), 1))
        change = s.arp(2, **(announce | {"sha": "d"}), authorized=True)
        self.assertEqual((change.change, change.previous), ("authorized", ("c",)))
        conflict = s.arp(3, **(announce | {"sha": "e"}))
        self.assertEqual((conflict.change, conflict.previous), ("conflict", ("c", "d")))
        self.assertEqual(s.arp(4, **REP, proxy=True).status, "proxy")
        self.assertEqual(s.arp(5, **(REP | {"tpa": "server"})).status, "spontaneous")

    def test_expirations_and_warmup(self):
        self.assertTrue(self.s.arp(0, **REQ).warming)
        self.assertEqual(self.s.tick(1999).after, 2)
        t = self.s.tick(2000)
        self.assertEqual((t.before, t.after, t.expired), (2, 1, ("request",)))
        self.assertEqual(self.s.tick(59999).after, 1)
        t = self.s.tick(60000)
        self.assertEqual((t.after, t.expired, t.warming), (0, ("claim",), False))
        with self.assertRaises(ValueError):
            self.s.tick(1)

    def test_arp_direction_ties_and_missing(self):
        self.s.arp(0, **REQ)
        self.assertTrue(self.s.arp(1, **(REP | {"tha": "other"})).abstain)
        self.assertEqual(self.s.arp(2, **REP).status, "paired")
        self.s.arp(3, **REQ)
        self.assertEqual(self.s.arp(4, **REP).status, "ambiguous")
        self.assertEqual(self.s.arp(5, **(REP | {"sha": None})).status, "incomplete")
        self.assertEqual(self.s.arp(2003, **REP).status, "missing")

    def test_same_id_distinct_question_and_reordered_set(self):
        self.s.dns(0, **Q)
        self.s.dns(2, **(Q | {"question": "two"}))
        t = self.s.dns(3, **R)
        self.assertEqual((t.status, t.candidates), ("paired", (1,)))
        self.assertEqual(self.s.dns(4, **(R | {"answers": ("a", "b", "a")})).status, "same")
        self.assertEqual(self.s.dns(5, **(R | {"answers": ("z",)})).status, "different")
        self.assertEqual(self.s.dns(6, **(R | {"question": "two"})).candidates, (2,))

    def test_missing_and_ambiguous(self):
        self.assertTrue(self.s.dns(0, **R).abstain)
        self.s.dns(1, **Q)
        for field in ({"src": ("other", 53)}, {"qtype": "AAAA"}, {"qclass": "CH"},
                      {"opcode": 1}, {"dst": ("host", 1001)}):
            self.assertEqual(self.s.dns(2, **(R | field)).status, "missing")
        self.assertEqual(self.s.dns(2, **(R | {"answers": None})).status, "incomplete")
        self.s.dns(3, **Q)
        t = self.s.dns(4, **R)
        self.assertTrue(t.abstain)
        self.assertEqual((t.status, len(t.candidates)), ("ambiguous", 2))
        self.assertEqual(self.s.dns(2003, **R).status, "missing")

    def test_tc_and_distinct_tcp_return(self):
        self.s.dns(0, **Q)
        t = self.s.dns(1, **R, truncated=True)
        self.assertTrue(t.abstain)
        self.assertEqual(t.status, "truncated")
        tcp = dict(transport="tcp", connection="first")
        new = self.s.dns(2, **(Q | {"src": ("host", 2000), "ident": 5}), **tcp)
        self.assertEqual((new.status, new.related), ("query", (1,)))
        reply = R | {"dst": ("host", 2000), "ident": 5}
        self.assertTrue(self.s.dns(3, **reply, transport="tcp", connection="other").abstain)
        self.assertEqual(self.s.dns(4, **reply, **tcp).candidates, (new.number,))
        self.assertEqual(self.s.dns(5, **R).status, "paired")

    def test_bounded_memory(self):
        for s in (State(SCOPE, max_entries=1), State(SCOPE, max_bytes=1)):
            s.dns(0, **Q)
            t = s.dns(1, **(Q | {"question": "two"}))
            self.assertTrue(t.dropped and t.abstain)
            self.assertLessEqual(t.after, s.max_entries)
            self.assertLessEqual(t.size, s.max_bytes)
            self.assertTrue(s.dns(2, **R).degraded)
            self.assertFalse(s.tick(60001).degraded)

    def test_isolation_and_explicit_missing_fields(self):
        self.s.dns(0, **Q)
        for scope in (Scope("test", "session", "lan", "sensor"),
                      Scope("train", "session", "lan", "other"),
                      Scope("train", "session", "other", "sensor"),
                      Scope("train", "other", "lan", "sensor")):
            self.assertEqual(State(scope).dns(1, **R).status, "missing")
        for invalid in ({"question": None}, {"transport": "tcp"}, {"ident": None}):
            self.assertEqual(self.s.dns(2, **(Q | invalid)).status, "incomplete")

    def test_history_after_eviction_and_byte_limit(self):
        # Include the full serialized expiry at the tested clock magnitude.
        cost = self.s.dns(60001, **Q).size
        s = State(SCOPE, max_bytes=cost)
        first = s.dns(0, **Q)
        self.assertFalse(first.history_ready)
        self.assertTrue(s.tick(60000).history_ready)
        self.assertEqual(s.expirations["query"], 1)
        s.dns(60001, **Q)
        second = s.dns(60002, **Q)
        self.assertEqual(s.losses, {"bytes": 1})
        self.assertFalse(second.history_ready)
        self.assertTrue(s.dns(60003, **R).abstain)
        self.assertTrue(s.tick(120003).history_ready)

    def test_return_to_earlier_claim_and_unsupported_answer(self):
        self.s.arp(0, **REQ)
        self.s.arp(1, **(REQ | {"sha": "d"}), authorized=True)
        t = self.s.arp(2, **REQ)
        self.assertEqual((t.last_claim, t.change), (("d", 1, 2), "conflict"))
        self.s.dns(3, **Q, qtype="AAAA")
        self.assertEqual(self.s.dns(4, **R, qtype="AAAA").status, "unsupported")
