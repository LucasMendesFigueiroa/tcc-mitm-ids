"""C05: audit existing, sanitized AWID3 metadata. Never assign a split."""
import csv
import gzip
import hashlib
import json
from collections import Counter
from itertools import islice, pairwise
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PARTS = tuple(f"A-{i:02d}" for i in range(54))
RESPONSES = {"dns": "1", "arp": "2"}


def summarize(parts, events):
    """Check cross-part order and measure adjacent gaps without bridging empty parts."""
    if not parts or any(n <= 0 for n in parts.values()):
        raise ValueError("empty export")
    groups, edges = [], []
    offset = previous_frame = previous_delta = 0
    previous_time = None
    expected = iter(parts)
    group = None
    for name, ordinal, frame, second, target, code in events:
        if not group or group["id"] != name:
            if next(expected, None) != name:
                raise ValueError("unexpected part order")
            if group:
                offset += parts[group["id"]]
            group = dict(id=name, linhas=parts[name], indicadores=0, dns=0, arp=0,
                         todos_inicio=second, dns_inicio=None, arp_inicio=None,
                         dns_fim=None, arp_fim=None)
            groups.append(group)
            prior_ordinal = 0
        delta = frame - (offset + ordinal)
        if not prior_ordinal < ordinal <= parts[name] or frame <= previous_frame:
            raise ValueError("invalid ordinal or frame order")
        if delta < previous_delta or (previous_time is not None and second < previous_time):
            raise ValueError("inconsistent export or clock")
        if target not in RESPONSES:
            raise ValueError("unknown protocol")
        group["indicadores"] += 1
        group["todos_fim"] = second
        group["defasagem_final"] = delta
        if code == RESPONSES[target]:
            if not group[target]:
                group[target + "_inicio"] = second
            group[target + "_fim"] = second
            group[target] += 1
        prior_ordinal, previous_frame = ordinal, frame
        previous_delta, previous_time = delta, second
    if len(groups) != len(parts):
        raise ValueError("incomplete export")
    for left, right in pairwise(groups):
        edge = dict(de=left["id"], para=right["id"])
        for key in ("todos", "dns", "arp"):
            a, b = left[key + "_fim"], right[key + "_inicio"]
            edge[key + "_s"] = None if a is None or b is None else b - a
        edges.append(edge)
    return groups, edges


def read_prefix(path, size):
    # C03-001 has no A-PC events. Consume exactly the AC prefix, never the holdout.
    with gzip.open(path, "rt", encoding="utf-8-sig", newline="") as stream:
        for row in islice(csv.DictReader(stream), size):
            if row["fonte"] not in PARTS:
                raise ValueError("unexpected source")
            second, remainder = divmod(int(row["disponivel_ns_rel"]), 1_000_000_000)
            if remainder:
                raise ValueError("time resolution differs from edition 001")
            yield (row["fonte"], int(row["ordinal"]), int(row["frame_declarado"]),
                   second, row["alvo"], row["op_ou_qr"])


def audit():
    """Reproduce the negative eligibility decision for this specific edition."""
    checks = (ROOT / "reports/parecer-001.sha256").read_text(encoding="utf8")
    digests = {name: h for h, name in (s.split("  ", 1) for s in checks.splitlines())}
    verified = {}

    def source(name):
        path = ROOT / "results" / name
        with path.open("rb") as f:
            digest = hashlib.file_digest(f, "sha256").hexdigest()
        if digest != digests["tcc-mitm-ids/results/" + name]:
            raise ValueError("changed audit input")
        verified[name] = digest
        return path

    def table(name, field):
        with source(name).open(encoding="utf-8-sig", newline="") as f:
            rows = [r for r in csv.DictReader(f) if r[field] in PARTS]
        if tuple(r[field] for r in rows) != PARTS:
            raise ValueError("missing or repeated parts")
        return {r[field]: r for r in rows}

    counts = table("C03-001/reconciliacao.csv", "fonte")
    labels = table("C04-001/contingencias.csv", "id")
    parts = {name: int(row["n"]) for name, row in counts.items()}
    total = sum(int(r["com_evento"]) for r in counts.values())
    groups, edges = summarize(parts, read_prefix(source("C03-001/eventos.csv.gz"), total))
    support = {target: Counter() for target in RESPONSES}
    for group in groups:
        key = group["id"]
        if (group["indicadores"] != int(counts[key]["com_evento"])
                or group["linhas"] != int(labels[key]["n"])):
            raise ValueError("unreconciled part")
        for target, suffix in (("dns", "_qr_1"), ("arp", "_oper_2")):
            n = {k: int(labels[key][k + suffix]) for k in ("normal", "cenario")}
            if sum(n.values()) != group[target]:
                raise ValueError("unreconciled response count")
            group[target + "_classes"] = n
            support[target].update(n)
    return dict(edicao="007", base="AWID3", cenario="Att21", hashes=verified,
                familia="A-PC e A-00 a A-53", episodios_independentes=None,
                decisao="sem particao por falta de grupos demonstrados",
                intersecao_real=None, particoes=[], suporte=support,
                partes=groups, fronteiras=edges)


if __name__ == "__main__":
    print(json.dumps(audit(), ensure_ascii=False, indent=2))
