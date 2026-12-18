"""Reject selection by homogeneous parts. Descriptive counters, no training labels."""
import json
from collections import Counter
from itertools import pairwise
from .boundaries import ROOT, RESPONSES, audit, read_prefix
from .pca_audit import EDGES, WAIT


def category(classes):
    n, c = classes["normal"], classes["cenario"]
    if any(type(x) is not int or x < 0 for x in (n, c)) or n+c == 0:
        raise ValueError("no usable class counts")
    if n and c:
        return "mista"
    return "normal" if n else "cenario"


def study():
    meta = audit()
    groups = {p["id"]: p for p in meta["partes"]}
    n = sum(g["indicadores"] for g in groups.values())
    names = ("total", "inicial", "intermediario", "final")
    output = {k: {name: Counter(normal=0, cenario=0, mista=0) for name in names}
              for k in RESPONSES}
    spans = list(pairwise(EDGES))
    for part, _, _, t, target, code in read_prefix(ROOT / "results/C03-001/eventos.csv.gz", n):
        if code != RESPONSES[target]:
            continue
        kind = category(groups[part][target + "_classes"])
        output[target]["total"][kind] += 1
        for name, (start, stop) in zip(names[1:], spans):
            if start + WAIT <= t < stop:
                output[target][name][kind] += 1
                break
    for k in RESPONSES:
        if sum(output[k]["total"].values()) != sum(meta["suporte"][k].values()):
            raise ValueError("unreconciled responses")
    return dict(edicao="010", cortes=EDGES, espera_s=WAIT, hashes=meta["hashes"],
                escopo="respostas por tipo de parte; total antes de esperas", resultados=output)


if __name__ == "__main__":
    print(json.dumps(study(), indent=2))
