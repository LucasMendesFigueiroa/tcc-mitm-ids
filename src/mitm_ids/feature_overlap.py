"""Post-hoc check of distinct vectors and exact repetition. No fitting."""
from collections import Counter
import json

from .awid_features import COLUMNS, LOCAL, OUT, ROOT
from .boundaries import audit
from .compare_features import joined


def profile(rows, positions, initial):
    counts = Counter((tuple(v[j] for j in positions), label) for v, label in rows)
    distinct = {x for x, _ in counts}
    if any(None in x for x in distinct):
        raise ValueError("unexpected missing feature")
    # Independent form of sum of minority counts using the absolute class imbalance.
    diff = sum(abs(counts[x, "normal"] - counts[x, "cenario"]) for x in distinct)
    return dict(n=len(rows), distintos=len(distinct), minimo=(len(rows)-diff)//2,
                respostas_vistas=None if initial is None else sum(
                    n for (x, _), n in counts.items() if x in initial)), distinct


def study():
    config = json.loads((OUT/"controle.json").read_text(encoding="utf8"))
    ref = json.loads((ROOT/"reports/atributos-012b.json").read_text(encoding="utf8"))
    if config["sha256"] != ref["tabelas"]:
        raise ValueError("wrong edition")
    result = {p: [] for p in COLUMNS}
    first = {}
    for p, a, rows in joined(audit(), config):
        sets = {"volume": (0, 1), "local": tuple(range(2+len(LOCAL[p]))),
                "sem_volume": tuple(range(2, 2+len(LOCAL[p])))}
        sets.update({name: (0, 1, COLUMNS[p].index(name)) for name in LOCAL[p]})
        block = {}
        for name, positions in sets.items():
            stats, xs = profile(rows, positions, first.get((p, name)))
            if a == 0:
                first[p, name] = xs
            if name in ("volume", "local"):
                check = ref["resultados"][p][len(result[p])]["comparacoes"][name]["ampliado"]
                if stats["minimo"] != check["minimo"] or stats["distintos"] != check["vetores"]:
                    raise ValueError("disagreement")
            block[name] = stats
        result[p].append(block)
    return dict(edicao="012b", tabelas=config["sha256"], resultados=result)


if __name__ == "__main__":
    print(json.dumps(study(), indent=2))
