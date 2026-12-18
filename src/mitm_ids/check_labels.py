"""Read the isolated annotation table, never the original captures or CSVs."""
import csv
import gzip
import hashlib
import io
import json
from collections import Counter, defaultdict
from itertools import pairwise

from .agreement import histories
from .boundaries import ROOT, RESPONSES, audit, read_prefix
from .pca_audit import EDGES, WAIT, project
from .recover_labels import OUT, HEADER, EXPECTED
from .temporal import sample

LABEL_SHA = "90293f0d95b567d4cf9de5f2225354a2ae49151cb5759ea97c2ecfb9b4183c82"
PCA_SHA = "fec3564ca2cdf96eff0bd6ef23d04840c37eda1aa9745c096d3cc8d4efee2302"
CLASSES = ("normal", "cenario")


def checked(path, digest):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("evidence changed")
    return data


def align(events, rows, examples):
    # The reference stream has strictly increasing ordinals per part (boundaries.audit).
    for part, ordinal, _, t, target, code in events:
        label = None
        if code == RESPONSES[target]:
            row = next(rows, None)
            if not row or len(row) != len(HEADER) or row[:4] != [part, str(ordinal), "1", target]:
                raise ValueError("response key mismatch")
            label, truth = row[4:]
            if label not in CLASSES or truth:
                raise ValueError("invalid annotation")
            if examples.pop((part, ordinal, target), label) != label:
                raise ValueError("sample mismatch")
        yield part, t, target, code, label
    if next(rows, None) is not None or examples:
        raise ValueError("unmatched annotation")


def streams(meta):
    examples = sample(meta["hashes"])
    if len(examples) != 4:
        raise ValueError("incomplete sample")
    size = sum(g["indicadores"] for g in meta["partes"])
    source = read_prefix(ROOT / "results/C03-001/eventos.csv.gz", size)
    data = checked(OUT / "classes.csv.gz", LABEL_SHA)
    counts = Counter()
    series = {k: [] for k in RESPONSES}
    with gzip.open(io.BytesIO(data), "rt", encoding="utf8", newline="") as f:
        reader = csv.reader(f, strict=True)
        if tuple(next(reader)) != HEADER:
            raise ValueError("invalid header")
        for part, t, target, code, label in align(source, reader, examples):
            series[target].append((t, code, label))
            if label:
                counts[part, target, label] += 1
    for group in meta["partes"]:
        for target in RESPONSES:
            for label in CLASSES:
                if counts[group["id"], target, label] != group[target+"_classes"][label]:
                    raise ValueError("margin mismatch")
    return series


def describe(rows, fit=None):
    support = Counter()
    pairs = defaultdict(Counter)
    seconds = defaultdict(set)
    rule, pcad = Counter(), Counter()
    for t, x, label in rows:
        support[label] += 1
        pairs[x][label] += 1
        seconds[t].add(label)
        if x[1] > x[0]:
            rule[label] += 1
        if fit and project(x, fit)[1]**2 > fit["q95"]:
            pcad[label] += 1

    def both(counts):
        return {label: counts[label] for label in CLASSES}

    return dict(respostas=both(support), segundos=len(seconds),
                segundos_por_classe={k: sum(k in s for s in seconds.values()) for k in CLASSES},
                segundos_mistos=sum(len(s) == 2 for s in seconds.values()),
                vetores=len(pairs), vetores_mistos=sum(len(c) == 2 for c in pairs.values()),
                divergencias_minimas=sum(min(c[k] for k in CLASSES) for c in pairs.values()),
                regra_sinaliza=both(rule), pcad_sinaliza=both(pcad) if fit else None)


def observations(series, target, start, stop, wait):
    events = [(t, c, y) for t, c, y in series if start <= t < stop]
    x = histories(((t, c) for t, c, _ in events), target)
    for t, _, y in events:
        if y and t >= start + wait:
            yield t, x[t], y


def study():
    meta = audit()
    pca = json.loads(checked(ROOT / "reports/pca-010.json", PCA_SHA))
    if (tuple(pca["edges"]) != EDGES or pca["wait"] != WAIT or
            pca["input_sha256"] != meta["hashes"]["C03-001/eventos.csv.gz"]):
        raise ValueError("inconsistent PCA input")
    results = {}
    for target, series in streams(meta).items():
        all_rows = describe(observations(series, target, 0, EDGES[-1], 0))
        if all_rows["respostas"] != EXPECTED[target]:
            raise ValueError("response count mismatch")
        ref = pca["results"][target]
        blocks = []
        for i, (a, b) in enumerate(pairwise(EDGES)):
            block = describe(observations(series, target, a, b, WAIT), ref["fit"])
            if (sum(block["respostas"].values()) != ref["blocks"][i]["responses"] or
                    sum(block["pcad_sinaliza"].values()) != ref["blocks"][i]["above_q95"]):
                raise ValueError("PCAD mismatch")
            blocks.append(block)
        excluded = {k: all_rows["respostas"][k] - sum(r["respostas"][k] for r in blocks)
                    for k in CLASSES}
        results[target] = dict(integral=all_rows, trechos=blocks, fora_dos_trechos=excluded)
    return dict(edicao="011", escopo="AWID3 Att21, anotacao publicada, sem treino",
                sha_classes=LABEL_SHA, sha_pca=PCA_SHA, auditoria=meta["hashes"],
                cortes_s=EDGES, espera_s=WAIT, amostras_conferidas=4, resultados=results)


if __name__ == "__main__":
    print(json.dumps(study(), indent=2))
