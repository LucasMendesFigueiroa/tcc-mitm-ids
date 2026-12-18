"""C07 experimental profile for Att21. No labels read into the feature pipeline."""
import csv
import gzip
import hashlib
import io
import json
import re
from collections import Counter, defaultdict, deque
from ipaddress import IPv4Address
from itertools import groupby
from .boundaries import PARTS, RESPONSES, ROOT, audit, read_prefix
from .pca_audit import EDGES, WAIT
from .sources import manifest, verified

OUT = ROOT / "results/atributos-012b"
FIELDS = ("frame.number", "arp.opcode", "dns.flags.response",
          "arp.hw.type", "arp.proto.type", "arp.hw.size", "arp.proto.size",
          "arp.src.proto_ipv4", "arp.src.hw_mac", "ip.src", "ip.ttl",
          "dns.count.queries", "dns.count.answers", "dns.count.auth_rr",
          "dns.count.add_rr", "dns.flags.authoritative")
LOCAL = dict(arp=("par_previo", "outro_mac_previo"), dns=("qd", "an", "ns", "ar", "aa"))
CONTEXT = dict(arp=("A06", "A07", "A08"), dns=("D07",))
BASE = ("pedidos_5s", "respostas_5s")
KEY = ("fonte", "ordinal", "mensagem", "alvo")
COLUMNS = {p: BASE + LOCAL[p] + CONTEXT[p] for p in RESPONSES}


def number(s, limit=65535):
    if s.isascii() and s.isdecimal() and len(s) <= 5 and int(s) <= limit:
        return int(s)
    return None


def ipv4(s):
    try:
        a = IPv4Address(s)
    except ValueError:
        return None
    return None if a.is_unspecified or a.is_multicast or int(a) == 0xffffffff else int(a)


def claim(values):
    hw, proto, hlen, plen, ip, mac = values
    if (hw, hlen, plen) != ("1", "6", "4") or proto.lower() not in ("0x0800", "0x800", "0x00000800", "2048"):
        return None
    addr = ipv4(ip)
    if addr is None or not re.fullmatch(r"(?:[A-Fa-f0-9]{2}:){5}[A-Fa-f0-9]{2}", mac):
        return None
    link = int(mac.replace(":", ""), 16)
    return (addr, link) if link and not (link >> 40) & 1 else None


def route(ip, ttl):
    addr, ttl = ipv4(ip), number(ttl, 255)
    return (addr, ttl) if addr is not None and ttl else None


def decode_csv(f, sid, expected, events, counts):
    rows = csv.reader(f, strict=True)
    header = [k.strip().lower() for k in next(rows)]
    if len(header) != 254 or any(header.count(k) != 1 for k in FIELDS):
        raise ValueError("unexpected columns")
    idx = [header.index(k) for k in FIELDS]
    n = 0
    for n, row in enumerate(rows, 1):
        if len(row) != 254:
            raise ValueError("invalid width")
        op, qr = row[idx[1]].strip(), row[idx[2]].strip()
        if not (op or qr):
            continue
        target = "arp" if op else "dns"
        code = op or (qr if qr in ("0", "1") else "")
        ev = next(events, None)
        if (op and qr or not ev or ev[:3] != (sid, n, int(row[idx[0]]))
                or ev[4:] != (target, code)):
            raise ValueError("event mismatch")
        t = ev[3]
        if not code:
            counts["qr_indeterminado"] += 1
            continue
        pair, local = None, ()
        if op:
            pair = claim([row[j].strip() for j in idx[3:9]])
            counts["arp_valido" if pair else "arp_excluido"] += 1
        elif qr == "1":
            pair = route(row[idx[9]].strip(), row[idx[10]].strip())
            counts["ttl_valido" if pair else "ttl_ausente_ou_invalido"] += 1
            local = tuple(number(row[j].strip()) for j in idx[11:15]) + (number(row[idx[15]].strip(), 1),)
        yield t, target, code, pair, local, (sid, n, 1, target)
    if n != expected:
        raise ValueError("row count mismatch")


def records(meta, counts):
    entries = [e for e in manifest() if e["perfil"] == "AC"]
    if tuple(e["id"] for e in entries) != PARTS:
        raise ValueError("invalid input list")
    size = sum(g["indicadores"] for g in meta["partes"])
    events = read_prefix(ROOT / "results/C03-001/eventos.csv.gz", size)
    for entry, part in zip(entries, meta["partes"], strict=True):
        with verified(entry) as raw, io.TextIOWrapper(raw, encoding="latin1", newline="") as f:
            yield from decode_csv(f, entry["id"], part["linhas"], events, counts)
        print(entry["id"], "OK", flush=True)
    if next(events, None) is not None:
        raise ValueError("missing CSV indicators")


def context(past, t):
    volumes = Counter()
    by_ip, by_mac, paths = defaultdict(set), defaultdict(set), defaultdict(set)
    for when, totals, bindings, servers in past:
        if when >= t - 5:
            volumes.update(totals)
        for ip, mac in bindings:
            by_ip[ip].add(mac)
            by_mac[mac].add(ip)
        for ip, ttl in servers:
            paths[ip].add(ttl)
    def largest(mapping):
        return max(map(len, mapping.values()), default=None)
    global_values = {"arp": (largest(by_ip), sum(len(v) > 1 for v in by_ip.values()), largest(by_mac)),
                     "dns": (largest(paths),)}
    return volumes, by_ip, global_values


def vectors(events):
    """Consume tied seconds as batches. Never include this second in history."""
    past = deque()
    last, segment = -1, None
    for t, batch in groupby(events, key=lambda e: e[0]):
        if not last < t < EDGES[-1]:
            raise ValueError("clock")
        last = t
        start = max(s for s in EDGES if s <= t)
        if start != segment:
            past.clear()
            segment = start
        while past and past[0][0] < t - 60:
            past.popleft()
        volumes, by_ip, global_values = context(past, t)
        totals, bindings, servers = Counter(), set(), set()
        for _, target, code, pair, local, key in batch:
            reply = code == RESPONSES[target]
            totals[target, reply] += 1
            if pair:
                (bindings if target == "arp" else servers).add(pair)
            if not reply or t - start < WAIT:
                continue
            if target == "arp":
                local = (None, None)
                if pair:
                    ip, mac = pair
                    seen = by_ip.get(ip, ())
                    local = (int(mac in seen), int(len(seen) > int(mac in seen)))
            base = (volumes[target, False], volumes[target, True])
            yield key, base + local + global_values[target]
        past.append((t, totals, bindings, servers))


def run():
    if OUT.exists():
        raise FileExistsError("edition exists")
    meta = audit()
    buffers = {p: io.StringIO(newline="") for p in RESPONSES}
    writers = {p: csv.writer(buf, lineterminator="\n") for p, buf in buffers.items()}
    for p in writers:
        writers[p].writerow(KEY + COLUMNS[p])
    counts, sizes = Counter(), Counter()
    for key, vector in vectors(records(meta, counts)):
        p = key[-1]
        writers[p].writerow(key + vector)
        sizes[p] += 1
    if (sizes != Counter(arp=189266, dns=3268) or counts["qr_indeterminado"] != 98
            or not counts["arp_valido"] or counts["arp_valido"] + counts["arp_excluido"] != 314482
            or counts["ttl_valido"] + counts["ttl_ausente_ou_invalido"] != 4699):
        raise ValueError("unreconciled profile")
    OUT.mkdir(exist_ok=False)
    hashes = {}
    for p, buf in buffers.items():
        data = gzip.compress(buf.getvalue().encode("ascii"), mtime=0)
        hashes[p] = hashlib.sha256(data).hexdigest()
        with (OUT / (p+".csv.gz")).open("xb") as f:
            f.write(data)
    result = dict(edicao="012b", origem="Att21", auditoria=meta["hashes"], grade=EDGES,
                  espera=WAIT, colunas=COLUMNS, chaves=KEY, indicadores=counts, linhas=sizes, sha256=hashes)
    with (OUT / "controle.json").open("x", encoding="utf8") as f:
        json.dump(result, f, indent=2)
    print(counts, sizes, hashes)


if __name__ == "__main__":
    run()
