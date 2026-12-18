"""Partial identification of a descriptive count contrast. No fitted predictor."""
import json
from collections import Counter
from .boundaries import ROOT, RESPONSES, audit, read_prefix
from .temporal import sample, bounds


def histories(rows, protocol):
    """Request and reply counts in five prior completed seconds of the same stream."""
    request = {"dns": "0", "arp": "1"}[protocol]
    reply = RESPONSES[protocol]
    seconds = Counter()
    history = {}
    previous = -1
    for t, code in rows:
        if type(t) is not int or t < 0 or t < previous:
            raise ValueError("invalid clock")
        if code not in (request, reply, ""):
            raise ValueError("unexpected operation")
        if code == reply and t not in history:
            history[t] = tuple(sum(seconds[u, v] for u in range(t-5, t))
                               for v in (request, reply))
        if code:
            seconds[t, code] += 1
        previous = t
    return history


def limits(normal, scenario, hits, fixed):
    """Sharp bounds on scenario rows among hits, conditioned on published examples."""
    bounds(normal, scenario, hits)
    known = 0
    for label, hit in fixed:
        if label not in ("normal", "cenario") or type(hit) is not bool:
            raise ValueError("invalid known example")
        normal -= label == "normal"
        scenario -= label == "cenario"
        hits -= hit
        known += int(hit and label == "cenario")
    low, high = bounds(scenario, normal, hits)
    return known + low, known + high


def summarize(normal, scenario, hits, low, high):
    lo, hi = bounds(scenario, normal, hits)
    if not lo <= low <= high <= hi:
        raise ValueError("impossible range")
    x = [low, high]
    y = [normal - hits + count for count in x]
    matches = [a+b for a, b in zip(x, y)]
    return dict(normal=normal, cenario=scenario, indicacoes=hits,
                cenarios_corretos=x, normais_corretas=y, coincidencias=matches,
                global_fracao=([m/(normal+scenario) for m in matches] if normal+scenario else None),
                media_classes=([(a/scenario + b/normal)/2 for a, b in zip(x, y)]
                               if normal and scenario else None))


def study():
    manifest = audit()
    n = sum(g["indicadores"] for g in manifest["partes"])
    pending = sample(manifest["hashes"])
    rows = {k: [] for k in RESPONSES}
    for part, ordinal, _, t, target, code in read_prefix(ROOT / "results/C03-001/eventos.csv.gz", n):
        rows[target].append((part, ordinal, t, code))
    result = {}
    for target, stream in rows.items():
        past = histories(((t, code) for _, _, t, code in stream), target)
        if min(past) < 5:
            raise ValueError("partial leading interval")
        counts = Counter()
        fixed = {p["id"]: [] for p in manifest["partes"]}
        for part, ordinal, t, code in stream:
            if code != RESPONSES[target]:
                continue
            requests, replies = past[t]
            hit = replies > requests
            counts[part, hit] += 1
            key = part, ordinal, target
            if key in pending:
                fixed[part].append((pending.pop(key), hit))
        low = high = hits = 0
        for g in manifest["partes"]:
            p = g["id"]
            c = g[target + "_classes"]
            k = counts[p, True]
            if k + counts[p, False] != g[target]:
                raise ValueError("unreconciled subset")
            a, b = limits(c["normal"], c["cenario"], k, fixed[p])
            low += a
            high += b
            hits += k
        total = manifest["suporte"][target]
        normal, scenario = total["normal"], total["cenario"]
        result[target] = dict(segundos_de_resposta=len(past),
                              pares_de_contagens_distintos=len(set(past.values())),
                              contraste=summarize(normal, scenario, hits, low, high),
                              constante_cenario=summarize(normal, scenario, normal+scenario,
                                                          scenario, scenario),
                              constante_normal=summarize(normal, scenario, 0, 0, 0))
    if pending:
        raise ValueError("unmatched sample")
    return dict(edicao="009", origem="Att21, indicadores exportados C03 e marginais C04",
                criterio="mais respostas que pedidos do protocolo em [t-5,t)",
                hashes=manifest["hashes"], resultados=result)


if __name__ == "__main__":
    print(json.dumps(study(), ensure_ascii=False, indent=2))
