"""C05 exploratory time support. No per-event classes or model inputs are emitted."""
import argparse
import csv
import hashlib
import json
from collections import Counter
from itertools import pairwise
from .boundaries import PARTS, RESPONSES, ROOT, audit, read_prefix

GRIDS = {"tercos": (0, 208, 416, 623), "sensibilidade": (0, 374, 498, 623)}
DELAYS = (0, 62, 65, 107, 110)


def bounds(normal, scenario, kept):
    """Sharp limits for the number of normal responses in a subset of known size."""
    if (any(type(x) is not int or x < 0 for x in (normal, scenario, kept))
            or kept > normal + scenario):
        raise ValueError("inconsistent marginal counts")
    return max(0, kept - scenario), min(normal, kept)


def block(counts, labels, start, stop, delay, known=None):
    if not 0 <= start < stop or delay < 0 or counts.keys() != labels.keys():
        raise ValueError("invalid span or keys")
    seconds = Counter()
    total = low = high = 0
    for part, times in counts.items():
        normal, scenario = labels[part]
        if sum(times.values()) != normal + scenario:
            raise ValueError("response count mismatch")
        selected = 0
        for second, n in times.items():
            if start <= second < stop:
                total += n
                if second >= start + delay:
                    seconds[second] += n
                    selected += n
        # Remove confirmed published labels before bounding the remaining rows.
        fixed = (known or {}).get(part, ())
        if Counter(t for t, _ in fixed) - times:
            raise ValueError("known responses outside observed counts")
        inside = fixed_normal = 0
        for t, label in fixed:
            if label not in ("normal", "cenario"):
                raise ValueError("invalid class")
            normal -= label == "normal"
            scenario -= label == "cenario"
            if start + delay <= t < stop:
                inside += 1
                fixed_normal += label == "normal"
        lo, hi = bounds(normal, scenario, selected - inside)
        low += lo + fixed_normal
        high += hi + fixed_normal
    kept = sum(seconds.values())
    state = "ambas" if low > 0 and high < kept else "indeterminado"
    if high == 0 or low == kept:
        state = "ausente"
    return dict(inicio_s=start, fim_exclusivo_s=stop, espera_s=delay, total=total,
                retidas=kept, excluidas=total-kept, normal=(low, high),
                cenario=(kept-high, kept-low), segundos_com_resposta=len(seconds),
                maximo_em_um_segundo=max(seconds.values(), default=0), suporte=state)


def peak(times):
    """Maximum count in 60 consecutive integer seconds, independent of protocol."""
    return max((sum(times.get(i, 0) for i in range(t - 59, t + 1)) for t in times),
               default=0)


def sample(hashes):
    name = "C04-001/amostra.csv"
    path = ROOT / "results" / name
    check = (ROOT / "reports/parecer-001.sha256").read_text(encoding="utf8")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if f"{digest}  tcc-mitm-ids/results/{name}" not in check.splitlines():
        raise ValueError("changed sample")
    hashes[name] = digest
    rows = {}
    with path.open(encoding="utf-8-sig", newline="") as f:
        for r in csv.DictReader(f):
            if r["id"] not in PARTS or r["op_ou_qr"] != RESPONSES[r["alvo"]]:
                continue
            key = r["id"], int(r["linha"]), r["alvo"]
            if key in rows:
                raise ValueError("duplicate sample")
            rows[key] = r["classe_publicada"]
    return rows


def study(*, refine=True):
    # Audit pins hashes and reconciles each part with C03/C04 before using the prefix.
    prior = audit()
    n = sum(g["indicadores"] for g in prior["partes"])
    counts = {k: {p: Counter() for p in PARTS} for k in RESPONSES}
    pending = sample(prior["hashes"]) if refine else {}
    known = {k: {p: [] for p in PARTS} for k in RESPONSES}
    all_seconds = Counter()
    for name, ordinal, _, second, target, code in read_prefix(ROOT / "results/C03-001/eventos.csv.gz", n):
        if not 0 <= second < 623:
            raise ValueError("outside study grid")
        all_seconds[second] += 1
        if code == RESPONSES[target]:
            counts[target][name][second] += 1
            key = name, ordinal, target
            if key in pending:
                known[target][name].append((second, pending.pop(key)))
    if pending or sum(all_seconds.values()) != n or max(all_seconds) != 622:
        raise ValueError("incomplete metadata")
    rows = []
    for target in RESPONSES:
        labels = {}
        for g in prior["partes"]:
            c = g[target + "_classes"]
            labels[g["id"]] = c["normal"], c["cenario"]
        for grid, edges in GRIDS.items():
            for delay in DELAYS:
                blocks = [block(counts[target], labels, a, b, delay, known[target])
                          for a, b in pairwise(edges)]
                if sum(r["total"] for r in blocks) != sum(map(sum, labels.values())):
                    raise ValueError("unreconciled time grid")
                rows.extend(dict(alvo=target, grade=grid, **r) for r in blocks)
    return dict(edicao="008b" if refine else "008", escopo="AWID3 Att21, suporte de respostas, sem particoes",
                hashes=prior["hashes"], pico_indicadores_60s=peak(all_seconds),
                unidade="linha de resposta por segundo relativo, limites marginais inclusivos",
                resultados=rows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--marginals-only", action="store_true")
    args = parser.parse_args()
    print(json.dumps(study(refine=not args.marginals_only), ensure_ascii=False, indent=2))
