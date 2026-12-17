"""C02: seleção determinística para conferência manual, sem exportar imagens de pacotes."""
import csv
from io import TextIOWrapper
from .sources import manifest, verified
from .capture import packets
from .decode import Decoder


def samples(item):
    with verified(item) as f:
        if item["perfil"] in ("AC", "AWC", "DWC"):
            with TextIOWrapper(f, encoding="latin-1", newline="") as text:
                rows = csv.reader(text, strict=True)
                header = [c.strip().lower() for c in next(rows)]
                wanted = {"arp.opcode", "dns.flags.response"}
                for index, row in enumerate(rows, 1):
                    for key in sorted(wanted):
                        cell = row[header.index(key)].strip()
                        if cell in ("0", "1", "2"):
                            yield index, len(row), key, int(cell)
                            wanted.remove(key)
                    if not wanted:
                        break
            return
        decoder = Decoder()
        seen = set()
        for p in packets(f):
            r = decoder.read(p)
            if r.status in seen:
                continue
            raw = p.data
            if r.status == "protegido":
                start = int.from_bytes(raw[2:4], "little")
                fc = int.from_bytes(raw[start:start+2], "little")
                yield p.number, "radiotap", start, "tipo", (fc >> 2) & 3, "protected", (fc >> 14) & 1
                return
            if r.status == "arp" and p.interface.link == 1 and not r.vlans:
                import struct
                yield p.number, "tipo_ht_pt_hl_pl_op", *struct.unpack_from("!HHHBBH", raw, 12), len(raw), r.status
                seen.add("arp")
            if r.status == "dns" and p.interface.link == 1 and r.transport == "udp" and not r.vlans:
                import struct
                ihl = 4 * (raw[14] & 15)
                udp = 14 + ihl
                length = int.from_bytes(raw[udp+4:udp+6], "big")
                yield p.number, "ihl_udp_qd_an_ns_ar", ihl, length, *struct.unpack_from("!4H", raw, udp+12), r.status
                seen.add("dns")
            if len(seen) == 2:
                return


if __name__ == "__main__":
    for source in manifest():
        if source["perfil"] != "AC" or source["id"] == "A-00":
            for sample in samples(source):
                print(source["id"], *sample)
