"""Compare fixed feature sets against 011 on identical eligible responses."""
from collections import Counter, defaultdict
import csv
import gzip
import io
from itertools import pairwise
import json

from .awid_features import BASE, KEY, LOCAL, CONTEXT, COLUMNS, OUT, EDGES, WAIT
from .boundaries import ROOT, audit, read_prefix, RESPONSES
from .check_labels import CLASSES, LABEL_SHA, OUT as LABEL_DIR, align, checked, observations
from .temporal import sample


def summary(cells):
    shared = Counter()
    support = Counter()
    loss = 0
    for counts in cells.values():
        support.update(counts)
        if counts["normal"] and counts["cenario"]:
            shared.update(counts)
        loss += min(counts[k] for k in CLASSES)
    return dict(n=sum(support.values()), suporte={k: support[k] for k in CLASSES},
                vetores=len(cells), unicos=sum(sum(c.values()) == 1 for c in cells.values()),
                mistos={k: shared[k] for k in CLASSES}, minimo=loss if cells else None)


def compare(rows, p):
    variants = {"volume": (), "local": LOCAL[p], "historico": CONTEXT[p],
                "completo": LOCAL[p]+CONTEXT[p]}
    positions = {k: tuple(COLUMNS[p].index(name) for name in BASE+names)
                 for k, names in variants.items()}
    counts = {k: (defaultdict(Counter), defaultdict(Counter)) for k in variants}
    missing = Counter()
    for values, label in rows:
        if len(values) != len(COLUMNS[p]) or label not in CLASSES:
            raise ValueError("bad data")
        for col, value in zip(COLUMNS[p], values):
            if value is None:
                missing[col] += 1
        for k, idx in positions.items():
            x = tuple(values[i] for i in idx)
            if None not in x:
                base, extra = counts[k]
                base[x[:2]][label] += 1
                extra[x][label] += 1
    return dict(ausentes=missing, comparacoes={k: dict(controle=summary(a), ampliado=summary(b))
                                               for k, (a,b) in counts.items()})

def joined(meta, config):
    from .check_labels import HEADER
    expected = sample(meta["hashes"])
    size = sum(part["indicadores"] for part in meta["partes"])
    raw = ROOT / "results/C03-001/eventos.csv.gz"
    labels = checked(LABEL_DIR / "classes.csv.gz", LABEL_SHA)
    series = {p: [] for p in COLUMNS}
    keys = {p: [] for p in COLUMNS}
    with gzip.open(io.BytesIO(labels), "rt", encoding="utf8", newline="") as f:
        table = csv.reader(f)
        if tuple(next(table)) != HEADER:
            raise ValueError("annotation schema")
        events = read_prefix(raw, size)
        for event, (_, t, p, code, y) in zip(read_prefix(raw, size), align(events, table, expected), strict=True):
            series[p].append((t, code, y))
            if y and t - max(a for a in EDGES if a <= t) >= WAIT:
                keys[p].append((event[0], str(event[1]), "1", p))
    for p, seq in series.items():
        payload = checked(OUT / (p+".csv.gz"), config["sha256"][p])
        with gzip.open(io.BytesIO(payload), "rt", encoding="ascii", newline="") as f:
            reader = csv.reader(f)
            if tuple(next(reader)) != KEY + COLUMNS[p]:
                raise ValueError("feature schema")
            pairs = iter(zip(keys[p], reader, strict=True))
            for start, stop in pairwise(EDGES):
                rows = []
                for _, base, label in observations(seq, p, start, stop, WAIT):
                    key, row = next(pairs)
                    if key != tuple(row[:4]):
                        raise ValueError("feature key")
                    x = tuple(None if v == "" else int(v) for v in row[4:])
                    if x[:2] != base:
                        raise ValueError("wrong history")
                    rows.append((x, label))
                yield p, start, rows
            if next(pairs, None) is not None:
                raise ValueError("unmatched key")


def study():
    config = json.loads((OUT / "controle.json").read_text(encoding="utf8"))
    old = json.loads((ROOT / "reports/rotulos-011.json").read_text(encoding="utf8"))
    meta = audit()
    if (config["edicao"] != "012b" or config["auditoria"] != meta["hashes"]
            or tuple(config["grade"]) != EDGES or config["espera"] != WAIT
            or old["sha_classes"] != LABEL_SHA):
        raise ValueError("wrong version")
    result = {k: [] for k in COLUMNS}
    for p, a, rows in joined(meta, config):
        ref = old["resultados"][p]["trechos"][EDGES.index(a)]
        stats = compare(rows, p)
        base = stats["comparacoes"]["volume"]["controle"]
        if (base["suporte"] != ref["respostas"] or base["vetores"] != ref["vetores"]
                or base["minimo"] != ref["divergencias_minimas"]):
            raise ValueError("failed to reproduce 011")
        result[p].append(stats)
    return dict(edicao="012b", tabelas=config["sha256"], sha_classes=LABEL_SHA,
                grade=EDGES, espera=WAIT, resultados=result)


if __name__ == "__main__":
    print(json.dumps(study(), indent=2))
