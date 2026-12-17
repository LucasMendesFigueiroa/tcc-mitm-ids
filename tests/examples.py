"""Somente quadros fictícios em memória. Nenhum acesso a rede ou a arquivos."""
from io import BytesIO, StringIO
from struct import pack

ETH = bytes.fromhex("ffffffffffff 020000000001")
ARP = pack("!HHBBH", 1, 0x800, 6, 4, 1) + ETH[6:] + bytes([192, 0, 2, 1]) + bytes(6) + bytes([192, 0, 2, 2])
BASE = ETH + b"\x08\x06" + ARP
PADDED = BASE + bytes(18)
TAGS = ETH + pack("!HHHHH", 0x88a8, 7, 0x8100, 11, 0x806) + ARP
RADIO = pack("<BBHI", 0, 0, 8, 0)
WIFI = RADIO + pack("<HH", 0x0108, 0) + ETH + bytes(8) + bytes.fromhex("aaaa030000000806") + ARP
PROTECTED = WIFI[:9] + b"\x41" + WIFI[10:]

QUESTION = b"\x01x\x04test\x00" + pack("!HH", 1, 1)
QUERY = pack("!6H", 50, 0x0100, 1, 0, 0, 0) + QUESTION
PREFIXED = pack("!H", len(QUERY)) + QUERY
CYCLE = pack("!6H", 50, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c" + pack("!HH", 1, 1)


def rr(index):
    return pack("!HHHIH4B", 0xc00c, 1, 1, 60, 4, 192, 0, 2, index)


REPLY = pack("!6H", 50, 0x8180, 1, 2, 0, 1) + QUESTION + rr(1) + rr(2) + rr(3)


def ipv4(proto, body):
    ip = pack("!BBHHHBBH4B4B", 0x45, 0, 20 + len(body), 1, 0, 64, proto, 0,
              192, 0, 2, 1, 192, 0, 2, 2)
    return ETH + b"\x08\x00" + ip + body


def udp(payload):
    return ipv4(17, pack("!4H", 53, 50000, 8 + len(payload), 0) + payload)


def tcp(seq, payload):
    return ipv4(6, pack("!HHIIBBHHH", 50000, 53, seq, 0, 80, 16, 128, 0, 0) + payload)


def classic(*frames, link=1, endian="<", nano=False):
    magic = 0xa1b23c4d if nano else 0xa1b2c3d4
    raw = pack(endian + "IHHIIII", magic, 2, 4, 0, 0, 65535, link)
    for frame in frames:
        data, length = frame if isinstance(frame, tuple) else (frame, len(frame))
        raw += pack(endian + "4I", 1, 23, len(data), length) + data
    return BytesIO(raw)


def block(kind, data, order="<"):
    size = len(data) + 12
    return pack(order + "II", kind, size) + data + pack(order + "I", size)


def section(order="<"):
    return block(0x0a0d0d0a, pack(order + "IHHq", 0x1a2b3c4d, 1, 0, -1), order)


def idb(link, power, order="<"):
    return block(1, pack(order + "HHIHHB3x", link, 0, 65535, 9, 1, power), order)


def epb(iface, data, order="<"):
    head = pack(order + "5I", iface, 0, 5, len(data), len(data))
    return block(6, head + data + bytes(-len(data) % 4), order)


NG = section() + idb(1, 6) + idb(127, 9) + epb(0, PADDED) + epb(1, WIFI)
CSV = 'arp.opcode,dns.flags.response,dns.a,Label\n1,,,a\n1,0,b\n,1,"a,b",c\n'


def cases():
    return {
        "T01": classic(PADDED),
        "T02": classic(TAGS),
        "T03": classic(WIFI, PROTECTED, link=127),
        "T04": classic(udp(REPLY)),
        "T05": classic(tcp(5, PREFIXED[:1]), tcp(6, PREFIXED[1:])),
        "T06": classic(tcp(5, PREFIXED * 2)),
        "T07": classic(udp(CYCLE)),
        "T08": classic((BASE[:-1], len(BASE)), udp(REPLY[:-1])),
        "T09": BytesIO(NG),
        "T09b": BytesIO(NG + block(6, b"")[:-4] + bytes(4)),
        "T10": StringIO(CSV),
    }
