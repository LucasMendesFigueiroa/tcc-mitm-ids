"""Second calculation using second-level histograms and an alternate Q formula."""
from collections import Counter
from itertools import pairwise
import json
from math import ceil, log1p

from .boundaries import audit
from .check_labels import CLASSES, EDGES, WAIT, PCA_SHA, LABEL_SHA, ROOT, checked, streams


def histogram(series, target, start, stop):
    request, reply = ("0", "1") if target == "dns" else ("1", "2")
    seconds = Counter((t, code) for t, code, _ in series if start <= t < stop)
    labels = Counter((t, y) for t, _, y in series if start+WAIT <= t < stop and y)
    cells = {}
    for t in range(start + WAIT, stop):
        pair = tuple(sum(seconds[t-d, code] for d in range(1, 6)) for code in (request, reply))
        for y in CLASSES:
            if labels[t, y]:
                cells.setdefault(pair, Counter())[y] += labels[t, y]
    return cells


def residual(pair, fit):
    a, b = [(log1p(x)-m)/s for x, m, s in zip(pair, fit["mean"], fit["sd"])]
    return (a - fit["sign"]*b)**2 / 2


def compare(cells, fit, threshold, expected):
    classes, pcad, rule, shared = Counter(), Counter(), Counter(), Counter()
    for pair, counts in cells.items():
        classes.update(counts)
        if all(counts[y] for y in CLASSES):
            shared.update(counts)
        if pair[1] > pair[0]:
            rule.update(counts)
        if residual(pair, fit) > threshold:
            pcad.update(counts)
    if (classes != Counter(expected["respostas"]) or rule != Counter(expected["regra_sinaliza"])
            or pcad != Counter(expected["pcad_sinaliza"]) or len(cells) != expected["vetores"]
            or sum(min(c[y] for y in CLASSES) for c in cells.values()) != expected["divergencias_minimas"]):
        raise ValueError("inconsistent histogram")
    return {y: shared[y] for y in CLASSES}


def study():
    pca = json.loads(checked(ROOT / "reports/pca-010.json", PCA_SHA))
    obs = json.loads((ROOT / "reports/rotulos-011.json").read_text(encoding="utf8"))
    if obs["sha_classes"] != LABEL_SHA or obs["sha_pca"] != PCA_SHA:
        raise ValueError("inconsistent editions")
    results = {}
    for target, series in streams(audit()).items():
        fit = pca["results"][target]["fit"]
        blocks = [histogram(series, target, a, b) for a, b in pairwise(EDGES)]
        scores = sorted(q for x, c in blocks[0].items()
                        for q in [residual(x, fit)] * sum(c.values()))
        threshold = scores[ceil(.95*len(scores))-1]
        if abs(threshold - fit["q95"]) > 1e-12:
            raise ValueError("percentile mismatch")
        shared = [compare(b, fit, threshold, ref) for b, ref in
                  zip(blocks, obs["resultados"][target]["trechos"], strict=True)]
        results[target] = dict(empates_iniciais=scores.count(threshold),
                               diferenca_q95=threshold-fit["q95"], respostas_em_pares_mistos=shared)
    return dict(edicao="011", sha_classes=LABEL_SHA, sha_pca=PCA_SHA, resultados=results)


if __name__ == "__main__":
    print(json.dumps(study(), indent=2))
