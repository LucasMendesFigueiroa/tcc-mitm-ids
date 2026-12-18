"""Verify the sanitized review queue against edition 011 and describe 012b."""
from collections import Counter
import csv
import gzip
import io
import json

from .compare_features import joined, audit, OUT, ROOT, LABEL_DIR, LABEL_SHA, checked


def resolve():
    from .boundaries import read_prefix, RESPONSES
    folder = ROOT/"results/revisao-012"
    with (folder/"pendentes.csv").open(encoding="utf8", newline="") as f:
        records = csv.reader(f)
        if next(records)[1] != "frame_declarado":
            raise ValueError("wrong source field")
        pending = {(p, int(frame), target): (msg, y, outcome, state)
                   for p, frame, msg, target, y, outcome, state in records}
    meta = audit()
    size = sum(g["indicadores"] for g in meta["partes"])
    result = []
    for p, n, frame, _, target, code in read_prefix(ROOT/"results/C03-001/eventos.csv.gz", size):
        if (p, frame, target) in pending:
            if code != RESPONSES[target]:
                raise ValueError("not a response")
            msg, y, outcome, state = pending.pop((p, frame, target))
            result.append([p, str(n), msg, target, y, outcome, state])
    if pending or len(result) != 287:
        raise ValueError("unresolved frame")
    return result


def verify():
    path = ROOT/"results/revisao-012/por-resposta.csv"
    rows = resolve()
    # Validate the logical ordinals before writing the queue.
    todo = {tuple(r[:4]): r[4:] for r in rows}
    if len(todo) != len(rows) or len(rows) != 287:
        raise ValueError("unexpected review keys")
    counts = Counter()
    with gzip.open(io.BytesIO(checked(LABEL_DIR/"classes.csv.gz", LABEL_SHA)), "rt") as f:
        for row in csv.reader(f):
            attrs = todo.pop(tuple(row[:4]), None)
            if attrs is not None:
                if attrs[0] != row[4] or row[5] or attrs[2] != "pendente":
                    raise ValueError("unexpected adjudication")
                counts[row[3], row[4], attrs[1]] += 1
    if todo or counts != Counter({("arp","normal","dentro"): 23, ("dns","normal","dentro"): 262,
                                  ("dns","normal","incerto"): 2}):
        raise ValueError("unexpected reasons")
    if not path.exists():
        with path.open("x", encoding="utf8", newline="") as f:
            w = csv.writer(f)
            w.writerow(("fonte","ordinal","mensagem","alvo","classe_publicada","filtro","revisao"))
            w.writerows(rows)
    with path.open(encoding="utf8", newline="") as f:
        if list(csv.reader(f))[1:] != rows:
            raise ValueError("different saved queue")


def study():
    cfg = json.loads((OUT/"controle.json").read_text())
    output = {"dns": [], "arp": []}
    for p, a, rows in joined(audit(), cfg):
        d = Counter()
        for x, y in rows:
            d[y] += 1
            if p == "arp":
                prior, other = x[2:4]
                if other:
                    d[y+"_outro_mac"] += 1
                if prior:
                    d[y+"_recorrente"] += 1
                if not prior and other:
                    d[y+"_outro_sem_par_previo"] += 1
            else:
                if x[3] == 0:
                    d[y+"_sem_resposta_na_secao"] += 1
                if x[6] == 1:
                    d[y+"_autoridade"] += 1
        output[p].append(dict(inicio=a, contagens=d))
    return output


if __name__ == "__main__":
    verify()
    actual = study()
    if actual != json.loads((ROOT/"reports/indicios-012.json").read_text()):
        raise ValueError("inconsistent signs")
    print("OK", len(actual), "protocols, 287 checked keys")

