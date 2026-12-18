"""Descriptive two-dimensional PCA on sanitized AWID3 metadata. No label input."""
import csv
import gzip
import hashlib
import json
from itertools import islice, pairwise
from math import ceil, copysign, fsum, log1p, sqrt
from statistics import mean, stdev

from .agreement import histories
from .boundaries import PARTS, RESPONSES, ROOT
from .temporal import GRIDS

EDGES = GRIDS["sensibilidade"]
WAIT = 65
N = 326263


def metadata():
    name = "results/C03-001/eventos.csv.gz"
    path = ROOT / name
    with path.open("rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    checks = (ROOT / "reports/parecer-001.sha256").read_text(encoding="utf8")
    if f"{digest}  tcc-mitm-ids/{name}" not in checks.splitlines():
        raise ValueError("changed evidence")
    streams = {k: [] for k in RESPONSES}
    with gzip.open(path, "rt", encoding="utf8", newline="") as f:
        for row in islice(csv.DictReader(f), N):
            second, rest = divmod(int(row["disponivel_ns_rel"]), 10**9)
            if row["fonte"] not in PARTS or rest or not 0 <= second < EDGES[-1]:
                raise ValueError("unexpected profile")
            streams[row["alvo"]].append((second, row["op_ou_qr"]))
    if sum(map(len, streams.values())) != N:
        raise ValueError("incomplete stream")
    return digest, streams


def vectors(stream, target, start, stop):
    rows = [(t, code) for t, code in stream if start <= t < stop]
    past = histories(rows, target)
    return [(t, past[t]) for t, code in rows if code == RESPONSES[target] and t >= start+WAIT]


def project(pair, fit):
    a, b = [(log1p(x)-m)/s for x, m, s in zip(pair, fit["mean"], fit["sd"])]
    sign = fit["sign"]
    return (a+sign*b)/sqrt(2), (a-sign*b)/sqrt(2)


def fit_initial(pairs):
    if len(pairs) < 2:
        raise ValueError("insufficient support")
    cols = list(zip(*[(log1p(a), log1p(b)) for a, b in pairs]))
    mu = list(map(mean, cols))
    sd = list(map(stdev, cols))
    if min(sd) <= 0:
        raise ValueError("constant feature")
    r = fsum((a-mu[0])*(b-mu[1]) for a,b in zip(*cols))/((len(pairs)-1)*sd[0]*sd[1])
    if abs(r) < 1e-12:
        raise ValueError("principal direction not identified")
    # For two standardized inputs the correlation matrix has diagonal (1,1).
    sign = copysign(1, r)
    fit = dict(mean=mu, sd=sd, correlation=r, sign=sign,
               pc1=[1/sqrt(2), sign/sqrt(2)], pc1_fraction=(1+min(1, abs(r)))/2)
    q = sorted(project(pair, fit)[1]**2 for pair in pairs)
    fit["q95"] = q[ceil(.95*len(q))-1]
    return fit


def summarize(rows, fit):
    if not rows:
        raise ValueError("empty interval")
    residual = [project(pair, fit)[1]**2 for _, pair in rows]
    flagged = [t for (t, _), q in zip(rows, residual) if q > fit["q95"]]
    return dict(responses=len(rows), seconds=len({t for t, _ in rows}),
                distinct_pairs=len({pair for _, pair in rows}), mean_q=mean(residual),
                above_q95=len(flagged), seconds_above=len(set(flagged)))


def analyze(stream, target):
    blocks = [vectors(stream, target, a, b) for a,b in pairwise(EDGES)]
    fit = fit_initial([p for _, p in blocks[0]])
    # Ties have identical histories. Refit with equal weight per occupied second.
    seconds = [list(dict(rows).items()) for rows in blocks]
    secondary = fit_initial([p for _, p in seconds[0]])
    check = []
    for rows in seconds:
        values = summarize(rows, secondary)
        check.append(dict(n=len(rows), above=values["above_q95"], mean=values["mean_q"]))
    return dict(fit=fit, blocks=[summarize(rows, fit) for rows in blocks],
                sensibilidade_por_segundo=dict(pc1_fraction=secondary["pc1_fraction"],
                                              q95=secondary["q95"], blocks=check))


def study():
    digest, streams = metadata()
    return dict(edition="010", scope="Att21, descriptive, no label-based fit",
                edges=EDGES, wait=WAIT, fields=["requests", "replies"], lookback=5,
                input_sha256=digest, results={k: analyze(s, k) for k,s in streams.items()})


if __name__ == "__main__":
    print(json.dumps(study(), indent=2))
