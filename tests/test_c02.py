"""Oráculo independente das contagens do leitor, conforme Guia Técnico T01–T10."""
import json
import unittest
from io import BytesIO, StringIO
from struct import pack

from src.mitm_ids.capture import Invalid, packets
from src.mitm_ids.decode import Decoder
from src.mitm_ids.dns import decode_dns
from src.mitm_ids.matrix import capture_matrix, csv_matrix
from examples import (BASE, PADDED, WIFI, ETH, REPLY, PREFIXED, QUERY, NG, CYCLE,
                      cases, classic, tcp, udp, epb, idb, section, block)


def readings(stream):
    decoder = Decoder()
    return [decoder.read(p) for p in packets(stream)]


class ManualReference(unittest.TestCase):
    def test_T01_arp(self):
        r, = readings(cases()["T01"])
        self.assertEqual((r.status, r.l3_offset, r.arp.opcode), ("arp", 14, 1))
        self.assertEqual(len(BASE) - r.l3_offset, 28)
        self.assertEqual(r.arp.sha, ETH[6:])
        self.assertEqual(r.arp.tpa, bytes([192, 0, 2, 2]))
        self.assertEqual(r.arp.tha, bytes(6))

    def test_T02_tags(self):
        r, = readings(cases()["T02"])
        self.assertEqual((r.l3_offset, r.vlans, r.status), (22, [7, 11], "arp"))

    def test_T03_radiotap(self):
        a, b = readings(cases()["T03"])
        self.assertEqual(a.l3_offset, 8 + 24 + 8)
        self.assertEqual(a.source_mac, a.arp.sha)
        self.assertEqual((a.status, b.status, b.arp), ("arp", "protegido", None))

    def test_T04_dns_sections(self):
        r, = readings(cases()["T04"])
        msg, = r.dns
        self.assertEqual([len(x) for x in (msg.questions, msg.answers, msg.authority,
                                          msg.additional)], [1, 2, 0, 1])
        self.assertEqual([rr.value[-1] for rr in msg.answers], [1, 2])
        self.assertEqual(msg.additional[0].value[-1], 3)
        self.assertEqual(msg.answers[1].owner, msg.questions[0][0])

    def test_T05_segmented(self):
        a, b = readings(cases()["T05"])
        self.assertEqual([len(a.dns), len(b.dns)], [0, 1])
        self.assertEqual(b.dns[0].origins, (1, 2))
        self.assertEqual(b.dns[0].ident, 50)

    def test_T06_two_messages(self):
        r, = readings(cases()["T06"])
        self.assertEqual([m.origins for m in r.dns], [(1,), (1,)])
        row, = capture_matrix(cases()["T06"], "T06")["interfaces"]
        self.assertEqual((row["n"], row["dns"]["fracao"], row["contagens"]["dns_mensagens"]),
                         (1, 1.0, 2))

    def test_T07_cycle(self):
        r, = readings(cases()["T07"])
        self.assertEqual((r.dns, r.errors), ([], ["dns_compressao_invalida"]))

    def test_T08_truncation(self):
        a, b = readings(cases()["T08"])
        self.assertEqual(a.errors, ["captura_truncada"])
        self.assertEqual(b.errors, ["dns_rdata_curta"])
        self.assertFalse(a.arp or b.dns)

    def test_T09_interfaces(self):
        a, b = packets(cases()["T09"])
        self.assertEqual((a.time_ns, b.time_ns), (5000, 5))
        result = capture_matrix(cases()["T09"], "T09")
        self.assertIsNone(result["erro_estrutural"])
        self.assertEqual([(r["interface"], r["enlace"], r["arp"]["registros"])
                          for r in result["interfaces"]], [(0, 1, 1), (1, 127, 1)])
        broken = capture_matrix(cases()["T09b"], "T09b")
        self.assertEqual(broken["erro_estrutural"], "rodape_bloco")
        self.assertEqual(sum(x["n"] for x in broken["interfaces"]), 2)

    def test_T10_csv(self):
        report = csv_matrix(cases()["T10"], "T10", 4)
        row, = report["interfaces"]
        self.assertEqual((row["n"], row["validos"], row["rejeitados"]), (3, 2, 1))
        self.assertEqual(row["disposicoes"]["possivel_lista"], 1)
        self.assertEqual(row["dns"]["registros"], 1)
        self.assertEqual(row["arp"]["registros"], 1)
        self.assertEqual(report["associacao_rr"], "indeterminada")


class Boundaries(unittest.TestCase):
    def test_every_shorter_prefix(self):
        for frame, link in [(BASE, 1), (WIFI, 127), (udp(REPLY), 1)]:
            for size in range(len(frame)):
                r, = readings(classic(frame[:size], link=link))
                self.assertTrue(r.errors, (link, size))
                self.assertFalse(r.arp or r.dns)

    def test_pcap_endianness_and_bounds(self):
        for endian in "<>":
            for nano in (False, True):
                p, = packets(classic(BASE, endian=endian, nano=nano))
                self.assertEqual(p.time_ns, 10**9 + (23 if nano else 23000))
        with self.assertRaisesRegex(Invalid, "arquivo_truncado"):
            list(packets(BytesIO(classic(BASE).getvalue()[:-1])))
        broken = classic(BASE).getvalue()[:32] + pack("<II", 2**30, 2**30)
        with self.assertRaisesRegex(Invalid, "limite_bloco"):
            list(packets(BytesIO(broken)))

    def test_pcapng_new_section(self):
        extra = section(">") + idb(1, 0x8a, ">") + epb(0, BASE, ">")
        p = list(packets(BytesIO(NG + extra)))[-1]
        self.assertEqual((p.interface.section, p.interface.hz, p.time_ns), (1, 1024, 4882812))
        with self.assertRaisesRegex(Invalid, "interface_inexistente"):
            list(packets(BytesIO(section() + epb(0, BASE))))

    def test_simple_packet_no_clock(self):
        p, = packets(BytesIO(section() + idb(1, 6) + block(3, pack("<I", 60) + PADDED)))
        self.assertIsNone(p.time_ns)
        self.assertEqual(p.data, PADDED)

    def test_unsupported_link(self):
        r, = readings(classic(BASE, link=999))
        self.assertEqual(r.errors, ["enlace_nao_suportado"])

    def test_tcp_residue_and_gap(self):
        raw = classic(tcp(7, PREFIXED[:6]), tcp(15, PREFIXED[8:]))
        row, = capture_matrix(raw, "incompleto")["interfaces"]
        self.assertEqual(row["dns"]["registros"], 0)
        self.assertEqual(row["erros"], {"tcp_lacuna": 1, "tcp_incompleto": 1})
        self.assertEqual(row["n"], 2)

    def test_retransmission_and_split(self):
        a = tcp(1, PREFIXED[:5])
        rows = readings(classic(a, a, tcp(6, PREFIXED[5:])))
        self.assertEqual(rows[1].status, "tcp_intervalo_repetido")
        self.assertEqual(rows[2].dns[0].origins, (1, 3))

    def test_tcp_independent_interfaces(self):
        raw = section() + idb(1, 6) * 2 + epb(0, tcp(1, PREFIXED[:1]))
        raw += epb(1, tcp(2, PREFIXED[1:])) + epb(0, tcp(2, PREFIXED[1:]))
        rows = readings(BytesIO(raw))
        self.assertEqual([len(r.dns) for r in rows], [0, 0, 1])
        self.assertEqual(rows[2].dns[0].origins, (1, 3))

    def test_bad_dns_then_good_in_same_segment(self):
        r, = readings(classic(tcp(1, pack("!H", len(CYCLE)) + CYCLE + PREFIXED)))
        self.assertEqual(r.status, "rejeitado")
        self.assertEqual(len(r.dns), 1)
        self.assertEqual(len(r.errors), 1)

    def test_tc_is_not_capture_loss(self):
        msg = decode_dns(QUERY[:2] + b"\x83\x00" + QUERY[4:], (1,))
        self.assertTrue(msg.truncated)

    def test_csv_absence_and_denominator(self):
        row, = csv_matrix(StringIO("arp.opcode,Label\n,b\n"), "vazio", 2)["interfaces"]
        self.assertEqual(row["arp"]["registros"], 0)
        self.assertIsNone(row["dns"]["registros"])
        row, = csv_matrix(StringIO("arp.opcode\n"), "sem_linhas", 1)["interfaces"]
        self.assertIsNone(row["arp"]["fracao"])
        with self.assertRaisesRegex(Invalid, "csv_coluna_ambigua"):
            csv_matrix(StringIO("arp.opcode,arp.opcode\n"), "ambiguo", 2)

    def test_csv_malformed_and_large_profiles(self):
        for width in (154, 254):
            h = ["arp.opcode", "dns.flags.response"] + ["x"] * (width - 2)
            stream = StringIO(",".join(h) + "\n" + ",".join(["", "0"] + [""] * (width - 2)) + '\n"')
            report = csv_matrix(stream, "teste", width)
            self.assertIsNotNone(report["erro_estrutural"])
            row, = report["interfaces"]
            self.assertEqual((row["n"], row["dns"]["registros"], row["rejeitados"]), (2, 1, 1))

    def test_reconciliation_and_sanitization(self):
        for case, stream in cases().items():
            report = csv_matrix(stream, case, 4) if case == "T10" else capture_matrix(stream, case)
            for i in report["interfaces"]:
                self.assertEqual(i["n"], i["validos"] + i["rejeitados"])
                self.assertEqual(i["n"], sum(i["disposicoes"].values()))
            for marker in ("192.0.2.", "x.test", "020000000001"):
                self.assertNotIn(marker, json.dumps(report))
