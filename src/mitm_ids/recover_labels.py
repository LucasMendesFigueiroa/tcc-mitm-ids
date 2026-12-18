"""C04 extension: recover only annotated, single-response AWID3 CSV rows."""
import csv
import gzip
import hashlib
import io
import json
from collections import Counter
from itertools import islice

from .audit import control, published
from .boundaries import PARTS, RESPONSES, ROOT, audit
from .capture import Invalid
from .events import Timeline, epoch, rows_csv
from .sources import manifest, verified

OUT = ROOT / "results/rotulos-011"
KEY = ("fonte", "ordinal", "mensagem", "alvo")
HEADER = KEY + ("classe_publicada", "autenticidade")
EXPECTED = {"dns": {"normal": 2093, "cenario": 2606},
            "arp": {"normal": 134, "cenario": 314051}}


def check_row(row, sid, ordinal, clock, events, counts):
    if row is None:
        raise Invalid("largura")
    frame, stamp, op, qr, label = row
    tick = clock.elapsed(epoch(stamp))
    if tick is None or not frame.isdecimal() or (op and qr):
        raise Invalid("registro_ambiguo")
    label = published(label, "AC")
    control(counts, label, op, qr)
    counts["n"] += 1
    if not (op or qr):
        return
    target = "arp" if op else "dns"
    value = op or qr
    domain = ("1", "2") if op else ("0", "1")
    code = value if value in domain else ""
    key = (sid, str(ordinal), "1", target)
    ev = next(events, None)
    if not ev or tuple(ev[k] for k in KEY) != key:
        raise Invalid("chave_c03")
    if (ev["qualidade"], ev["origens"], ev["frame_declarado"],
            ev["disponivel_ns_rel"], ev["op_ou_qr"]) != (
            "exportado", str(ordinal), str(int(frame)), str(tick), code):
        raise Invalid("valor_c03")
    if code == RESPONSES[target]:
        return key + (label, "")


def reconcile(counts, expected):
    ref = Counter({k: int(v) for k, v in expected.items() if k != "id"})
    if ref != counts:
        raise Invalid("marginais_c04")


def recover(items, expected, events, writer):
    clock = Timeline()
    totals = Counter()
    support = {p: Counter() for p in RESPONSES}
    for item in items:
        sid = item["id"]
        counts = Counter()
        with verified(item) as stream, io.TextIOWrapper(stream, encoding="latin1", newline="") as f:
            for n, row in rows_csv(f, 254):
                result = check_row(row, sid, n, clock, events, counts)
                if result:
                    writer.writerow(result)
                    support[result[3]][result[4]] += 1
        reconcile(counts, expected[sid])
        totals.update(counts)
        print(sid, counts["n"], "OK", flush=True)
    if next(events, None) is not None or support != EXPECTED or totals["n"] != 2668567:
        raise Invalid("totais")
    return totals, support


def run():
    if OUT.exists():
        raise FileExistsError("edicao_existente")
    items = [r for r in manifest() if r["perfil"] == "AC"]
    if tuple(r["id"] for r in items) != PARTS or len({r["sha256"] for r in items}) != len(PARTS):
        raise Invalid("lista_awid3")
    meta = audit()
    size = sum(g["indicadores"] for g in meta["partes"])
    if size != 326263 or meta["suporte"] != EXPECTED:
        raise Invalid("referencia")
    with (ROOT / "results/C04-001/contingencias.csv").open(encoding="utf-8-sig", newline="") as f:
        expected = {r["id"]: r for r in csv.DictReader(f) if r["id"] in PARTS}
    # Nothing is published before all parts pass. The signed-off C03 prefix is AC only.
    data = io.BytesIO()
    with gzip.open(ROOT / "results/C03-001/eventos.csv.gz", "rt", encoding="utf8", newline="") as f, \
            gzip.GzipFile(fileobj=data, mode="wb", mtime=0) as z, \
            io.TextIOWrapper(z, encoding="utf8", newline="") as out:
        writer = csv.writer(out, lineterminator="\n")
        writer.writerow(HEADER)
        totals, support = recover(items, expected, islice(csv.DictReader(f), size), writer)
    payload = data.getvalue()
    uncertain = totals["normal_qr_incerto"] + totals["cenario_qr_incerto"]
    n = sum(sum(c.values()) for c in support.values())
    if uncertain != 98 or n != 318884:
        raise Invalid("suporte")
    summary = dict(edicao="011", base="AWID3", sessao="Att21", manifesto="1.5",
                   fontes={r["id"]: r["sha256"] for r in items}, auditoria=meta["hashes"],
                   linhas=totals["n"], indicadores=size, sem_indicador=totals["n"]-size,
                   solicitacoes=size-n-uncertain, qr_incerto=uncertain, respostas=n,
                   suporte=support, autenticidade_confirmada=0,
                   sha256=hashlib.sha256(payload).hexdigest())
    OUT.mkdir(exist_ok=False)
    with (OUT / "classes.csv.gz").open("xb") as f:
        f.write(payload)
    with (OUT / "controle.json").open("x", encoding="utf8") as f:
        json.dump(summary, f, indent=2)
    print(n, support, summary["sha256"])


if __name__ == "__main__":
    run()
