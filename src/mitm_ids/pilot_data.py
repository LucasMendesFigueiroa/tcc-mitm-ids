"""Att21-only retrospective pilot. Metadata and labels never enter the feature matrix."""
import csv
import gzip
import hashlib
import io
from collections import Counter
from itertools import islice
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
DEST = ROOT / "results/piloto-014"
HASHES = {
    "results/rotulos-011/classes.csv.gz": "90293f0d95b567d4cf9de5f2225354a2ae49151cb5759ea97c2ecfb9b4183c82",
    "results/atributos-012b/dns.csv.gz": "857782bd5552451d73cdd608189bf44e7c0a3f875bb680240667f37cbf616411",
    "results/atributos-012b/arp.csv.gz": "a4a95fe743e69e71a4afb736b9a3bfab5566125e9185ef64838d3c1d1c6e580b",
    "results/C03-001/eventos.csv.gz": "40ab24c47fa88d99c555e0c452b694b4235d9a12712cd9d127ae4633525fecb9",
    "reports/revisao-013/casos.csv": "7cf31be03c494f1a3f0efac658679a85974eb3ac45948e68c467a0dce124e7b7",
    "reports/pca-010.json": "fec3564ca2cdf96eff0bd6ef23d04840c37eda1aa9745c096d3cc8d4efee2302",
}
KEY = ("fonte", "ordinal", "mensagem", "alvo")
VOLUME = ("pedidos_5s", "respostas_5s")
LOCAL = {"arp": ("par_previo", "outro_mac_previo"), "dns": ("qd", "an", "ns", "ar", "aa")}
EXCLUDED = {"arp": ("A06", "A07", "A08"), "dns": ("D07",)}
EDGES = (0, 374, 498, 623)
TOTALS = {"dns": (1464, 1275, 529), "arp": (74, 77649, 111543)}
CODES = {"dns": ("0", "1"), "arp": ("1", "2")}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def checked(path):
    data = (ROOT/path).read_bytes()
    require(digest(data) == HASHES[path], "evidence changed")
    return data


def read(path):
    data = checked(path)
    if path.endswith(".gz"):
        data = gzip.decompress(data)
    return csv.DictReader(io.StringIO(data.decode("utf-8-sig"), newline=""), strict=True)


def key(r):
    return tuple(r[c] for c in KEY)


def schema(p, names):
    require(tuple(names) == KEY+VOLUME+LOCAL[p]+EXCLUDED[p], "schema mismatch")


def section(t):
    require(0 <= t < EDGES[-1], "time")
    return sum(t >= e for e in EDGES[1:])


def history(counts, t):
    """Ten successive five-second bins, no current-second contribution."""
    require(t-EDGES[section(t)] >= 65, "warmup")
    return counts[t-50:t].reshape(10, 5, 2).sum(axis=1)


def load():
    counts = {p: np.zeros((623,2), dtype=np.int64) for p in CODES}
    times, seen, last = {}, Counter(), -1
    parts = {f"A-{i:02d}" for i in range(54)}
    for r in islice(read("results/C03-001/eventos.csv.gz"), 326263):
        t, rest = divmod(int(r["disponivel_ns_rel"]), 10**9)
        require(r["fonte"] in parts and last <= t < 623 and not rest, "unexpected scope or clock")
        last = t
        p, op = r["alvo"], r["op_ou_qr"]
        if not op:
            require(p == "dns", "missing opcode")
            seen["unknown"] += 1
            continue
        j = CODES[p].index(op)
        counts[p][t,j] += 1
        if j:
            k = key(r)
            require(k not in times, "duplicate response")
            times[k] = t
    require(sum(c.sum() for c in counts.values()) == 326165 and seen["unknown"] == 98, "scope")
    labels = {}
    for r in read("results/rotulos-011/classes.csv.gz"):
        k = key(r)
        require(k in times and k not in labels and not r["autenticidade"], "unmatched annotation")
        labels[k] = {"normal":0, "cenario":1}[r["classe_publicada"]]
    require(len(labels) == len(times) == 318884, "incomplete labels")
    queue = {key(r) for r in read("reports/revisao-013/casos.csv")}
    require(len(queue) == 287 and queue <= labels.keys(), "queue")
    results = {}
    eligible = {k for k,t in times.items() if t-EDGES[section(t)] >= 65}
    for p in ("dns","arp"):
        rows = read(f"results/atributos-012b/{p}.csv.gz")
        schema(p, rows.fieldnames)
        blocks = [[],[],[]]
        windows = {}
        for r in rows:
            k = key(r)
            require(k in eligible and k[-1] == p, "duplicate or invalid key")
            eligible.remove(k)
            t = times[k]
            i = section(t)
            if t not in windows:
                windows[t] = history(counts[p],t)
            x = tuple(int(r[c]) for c in VOLUME+LOCAL[p])
            require(x[:2] == tuple(windows[t][-1]) and min(x) >= 0, "volume mismatch")
            blocks[i].append((k,t,x,labels[k],k in queue))
        require(tuple(map(len,blocks))==TOTALS[p], "block support")
        results[p]=[]
        for rows_in_block in blocks:
            keys,times_block,x,y,flag=zip(*rows_in_block)
            results[p].append(dict(keys=keys, time=np.asarray(times_block),
                x=np.array(x,dtype=float), y=np.array(y), reviewed=np.array(flag),
                seq=np.array([windows[t] for t in times_block],dtype=float)))
    require(not eligible, "missing responses")
    return results


if __name__ == "__main__":
    for protocol, data in load().items():
        print(protocol, [(len(z["y"]),len(set(z["time"])),sum(map(int,z["reviewed"]))) for z in data])

